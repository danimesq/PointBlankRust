# RFC: adaptive spatial broad phase for the future 3D client

**Status:** Proposal only. No runtime code or dependency changes are included.  
**Date:** 2026-12-02  
**Scope:** Future client-side 3D scene queries, collision candidate generation, and other spatial queries that can demonstrate a measurable need.  
**Out of scope:** Point Blank packet formats, Auth/Game server authority, match protocol, hit/damage policy, and replacing a selected physics engine's internal broad phase without evidence.

## 1. Decision requested

Please consider the following two complementary spatial-index layouts for a future PointBlankRust 3D client:

1. **Dense CSR (Compressed Sparse Row) grid** for ordinary, bounded maps whose discretized 3D grid fits a measured memory and rebuild-time budget.
2. **Generation-stamped direct-address grid** for larger bounded maps where walking every possible cell on each rebuild becomes wasteful, but a fixed per-cell header table still fits the memory budget.

The proposed default is therefore **Dense CSR for normal-sized bounded maps and generation-stamped buckets for larger bounded maps**. This is a layout policy, not a claim that one fixed map-size threshold is already known for Point Blank.

The selection must use the actual 3D cell count, expected occupancy, entity-to-cell memberships, update rate, query workload, and a configured memory budget. The 2D experimental cutoffs in BananaBreadRust must not be copied verbatim: PointBlankRust is a 3D FPS workload, and a 3D grid can have dramatically more cells.

Keep a simple linear scan for very small entity sets when index construction would cost more than the queries. If a map is too large for a dense header table, evaluate a sparse index, hierarchical grid, loose octree, or the selected physics engine's own structures rather than allocating an unbounded table.

## 2. Why consider this

The existing PointBlankRust port is still focused on protocol and server foundations. Its porting plan deliberately leaves the client renderer and physics backend open. The WebPort reference uses a Three.js/Rapier client, but that does not make Rapier, a custom index, or any particular runtime a selected dependency in this Rust repository.

A future 3D client may need spatial queries for:

- Broad-phase candidate generation before exact collision tests.
- Character, projectile, and item proximity queries.
- Trigger volumes and interaction candidates.
- Visibility/interest queries, where appropriate to the client.
- Local prediction and presentation systems that need nearby entities.

These workloads are not interchangeable. A projectile ray, a capsule sweep, a character overlap, and a visibility query have different spatial footprints and update/query ratios. The index should produce conservative candidate sets; exact collision, ray tests, visibility rules, and gameplay decisions remain owned by their respective systems.

If the selected physics backend (for example, Rapier) already performs a given broad-phase task efficiently, do not build a second index for the same query merely because this RFC exists. First measure the backend's existing broad phase. A custom index may still be useful for non-physics queries or for a demonstrated integration gap, but it must have a distinct responsibility.

## 3. Proposed layouts

Let:

- C be the total number of cells in the bounded 3D grid (width × height × depth).
- M be the total entity-to-cell memberships (sum of cells overlapped by all indexed bounds).
- A be the number of occupied cells.
- K be the number of candidates returned by one query.
- Q be the number of cell queries in a simulation step.

Use integer cell coordinates and a documented AABB convention. Half-open bounds are a good default for static membership ([min, max)), but boundary behavior must be specified separately for incremental updates and swept queries. Do not rely on accidental float-to-int rounding.

### 3.1 Dense CSR grid

Build the bounded cell array using three passes:

1. Count memberships per cell into a flat offsets[cell + 1] array.
2. Prefix-sum counts to obtain [start, end) ranges.
3. Fill one contiguous entity-handle array in authoritative source iteration order.

Each cell query is direct-addressed and returns a contiguous slice.

Expected costs:

- Build: O(C + M).
- Query: O(1 + K).
- Storage: O(C + M).

Advantages:

- Simple, predictable memory layout.
- No per-cell heap allocation.
- No comparison sort.
- Good locality when the map grid is modest and most cells are traversed during rebuild anyway.
- Candidate order can exactly follow the caller's input order.

Trade-offs:

- Every rebuild must count/prefix-sum the full grid, including empty cells.
- Memory scales with the entire map volume, not just occupied cells.
- A 3D map can make C large very quickly. A grid that is modest in 2D may be unreasonable in 3D.

### 3.2 Generation-stamped direct-address buckets

Allocate a compact header for every cell once. Each header stores a generation stamp and the current bucket's count/start/cursor. During a rebuild:

1. Advance the generation.
2. Visit entity bounds and touch only the cells they overlap.
3. Add each touched cell to an active_cells list once.
4. Count memberships for those active cells.
5. Assign contiguous ranges to active cells.
6. Fill the flat entity-handle array in authoritative source iteration order.

A query computes the cell's direct address. If its generation does not match the current one, the cell is empty; otherwise, its contiguous candidate slice is returned.

Expected steady-state costs:

- Build: O(M + A).
- Query: O(1 + K).
- Storage: O(C + M), with the O(C) header table allocated once.

Advantages:

- Avoids clearing or prefix-scanning all cells on every rebuild.
- O(1) cell lookup.
- Contiguous candidate storage and predictable iteration.
- Preserves caller order without sorting.

Trade-offs:

- Still needs one header per possible cell, so it is not a solution for unbounded or extremely large sparse worlds.
- Generation wraparound needs an explicit full reset.
- Rebuild and update paths are more complex than the CSR version.
- The active-cell list and bucket offsets need checked arithmetic and allocation failure handling.

### 3.3 Keep the linear path for tiny workloads

The benchmark in BananaBreadRust demonstrated an important crossover: rebuilding an index can lose when only a few cells are queried. The PointBlank client should not unconditionally rebuild every physics step.

Start with a measured, configurable policy:

- Linear scan for a small entity count or very few cell misses.
- Build the chosen map-sized index when the expected query/update volume amortizes it.
- Retain the index and its allocations between frames.
- Record the crossover from representative Point Blank traces, not from a synthetic threshold imported from another engine.

Avoid an arbitrary fixed threshold hidden in code. Expose the policy as a documented configuration initially, then tune it from recorded workloads.

## 4. Proposed default selection

The requested default is:

| Map/grid profile | Proposed layout | Reason |
|---|---|---|
| Small/normal bounded 3D map, grid fits the configured budget | **Dense CSR** | Simple two-pass/prefix-sum rebuild with direct contiguous buckets |
| Larger bounded 3D map, full-grid rebuild is expensive, header table still fits the budget | **Generation-stamped** | Avoids touching empty cells on every rebuild |
| Tiny entity count or low query volume | **Linear/lazy path** | Avoids paying for an index before it amortizes |
| Unbounded world or grid header exceeds memory budget | **Do not force either dense layout** | Evaluate sparse/hierarchical structures or the physics backend's existing broad phase |

The selection should be based on at least:

- C = grid_width × grid_height × grid_depth, with checked multiplication.
- Estimated header and offset-table bytes before allocating.
- Estimated M from actual entity bounds and cell size.
- Active/occupied cell ratio A / C.
- Entity count and fraction of entities moving each step.
- Unique cells queried and total query count per step.
- Rebuild time, query time, candidate count and memory high-water mark.

A configurable byte budget is safer than a magic maximum cell count because header layout and target pointer width affect actual memory. The selector must return a clear unsupported/fallback result rather than trying a huge allocation and hoping it succeeds.

## 5. Correctness contract

The broad phase is allowed to return false positives. It must never omit an entity that the exact query could touch.

The implementation proposal must establish these rules before it is connected to movement or collision:

1. **Stable identity:** use generation-checked entity handles or another scheme that cannot confuse a removed entity with a newly allocated entity reusing the same slot.
2. **Eligibility:** specify which lifecycle states are indexed. Dead, removed, dormant, spectator, or non-collidable objects must follow explicit game policy rather than incidental container membership.
3. **Order:** preserve the authoritative iteration order whenever downstream behavior can depend on the first candidate or event ordering. Do not sort by numeric entity ID as a substitute.
4. **Bounds:** use conservative 3D bounds for each shape. Rotated OBBs need conservative world-space bounds; capsules, projectiles, and swept volumes need shape-appropriate coverage.
5. **Cell edges:** define half-open/static coverage and the update/query boundary rules. Test exact cell-edge positions, negative coordinates, map edges, and world clipping.
6. **Movement updates:** define whether the index is rebuilt at a fixed simulation boundary or updated incrementally after each entity moves. A later query in the same step must not miss a newly moved collider.
7. **Stale entries:** if an incremental design intentionally keeps old candidates for the remainder of a step, document that conservative behavior and ensure exact tests use current entity state.
8. **Removal/reuse:** stale handles must be rejected safely after entity destruction or slot reuse.
9. **Determinism:** repeat the same input/state trace and obtain the same ordered candidate lists and query outcomes.
10. **Authority:** a client broad-phase result is never proof of a hit or damage event. Server-side validation and existing Game/match authority boundaries remain unchanged.

A broad phase should be treated as a candidate provider, not as the collision solver.

## 6. Update strategy

Two viable models should be evaluated:

### Snapshot-per-step

Collect eligible entities at a documented simulation boundary, build the selected index, and use it for the step. This is easiest to reason about, but the benchmark must include the complete rebuild cost. It is suitable only if queries within the step do not require observing intermediate entity movement, or if the simulation order explicitly makes the snapshot valid.

### Base snapshot plus ordered movement overlay

Build a base snapshot, then record entities that move, spawn, die, or change collision bounds during the step. Queries merge unchanged base candidates and current overlay candidates in authoritative iteration order. Materialized query buckets may require conservative append-only behavior until the next rebuild if that is what the source simulation contract requires.

This model can amortize work across sequential movement, but it is more complex. It needs tests for:

- Moving out of an already queried cell.
- Moving into an already queried cell.
- Moving into a not-yet-queried cell.
- Multiple moves during one step.
- Death/removal after a cell was queried.
- Spawn/revival after the base snapshot was built.
- Two cells that collide in any cache/hash layer, if one is used.
- Entity-handle reuse after removal.
- Multiple entities moving in a sequence where collision result order matters.

Do not batch or reorder movement merely to make index construction easier. That can alter collision outcomes and prediction.

## 7. Benchmark plan

Benchmark all strategies on the same deterministic 3D scenes and query traces:

- Linear scan.
- Dense CSR.
- Generation-stamped direct address.
- The selected physics backend's built-in broad phase, where it exposes an appropriate comparable operation.
- A sparse/hierarchical fallback for maps that exceed the dense memory budget.

Vary:

- Map dimensions and 3D cell count.
- Entity count and active/collidable fraction.
- Entity sizes and average memberships per entity.
- Static versus dynamic entity ratio.
- Percentage of entities moving each simulation step.
- Number of unique cells queried and total query count.
- Localized versus globally scattered entities and queries.
- Character overlap, projectile/ray, swept-volume, trigger and proximity query shapes.
- Empty, sparse, clustered and densely occupied scenes.

Record:

- CPU, OS, compiler, target, optimization profile and build features.
- Median, p95 and p99 build time, query time and full simulation-step time.
- Candidate count, exact collision-test count and false-positive ratio.
- Allocations, bytes retained, peak memory and cache behavior if available.
- Number of moved/removed/spawned entities and update-overlay work.
- Native and browser/WASM measurements separately, if both become supported targets.
- Renderer/GPU timings separately from simulation and physics timings.

Do not report only FPS or an isolated query_cell duration. A new index is useful only if its full build/update/query cost improves the relevant workload without changing results.

## 8. Differential and regression test gates

Before a custom index can replace a production candidate path:

1. Capture deterministic fixtures from the chosen reference client/physics path for representative maps and entity traces.
2. Compare the exact ordered candidate list for every queried cell or spatial region.
3. Compare exact narrow-phase outcomes using the same shapes and transforms.
4. Compare full per-step traces: positions, velocities, contacts, normals, grounded/airborne transitions, projectile outcomes and query/event ordering where observable.
5. Exercise static geometry, dynamic entities, character movement, projectile sweeps, triggers and map boundaries.
6. Run repeatability tests and assert stable traces.
7. Prove that the fallback path produces the same results when the index is disabled.
8. Run the same correctness suite on every supported target profile before enabling the feature there.

Where Rapier is selected, use its exact collision/query API as the comparison baseline for relevant shape tests. Do not pretend a simplified AABB oracle is equivalent to Rapier's contact generation or Point Blank's gameplay hit policy.

## 9. Integration boundaries

If accepted, introduce the implementation in a future client/physics crate only after that crate and its engine/backend responsibility are selected.

- Keep pb-protocol completely independent of spatial indexing.
- Keep Auth, Game, and match protocol/session crates independent of renderer and client physics dependencies.
- Do not put Point Blank weapon damage, hit authority, room state, or match rules into the index.
- Do not add a physics/renderer dependency solely to implement this proposal.
- Keep a headless test path so the index can be validated without a GPU, window, network socket, or proprietary game assets.
- Make the layout strategy selectable in tests and benchmarks; retain a safe fallback.
- Do not couple public APIs to Bevy, Rapier, Three.js or renderer-specific types unless a later engine decision explicitly requires it.

## 10. Suggested implementation sequence

1. Record the current renderer/physics decision status and choose a minimal headless query contract.
2. Implement a small 3D linear-scan oracle with stable handles and explicit AABB semantics.
3. Implement Dense CSR and generation-stamped versions behind the same internal query interface.
4. Add exact ordered-candidate and mid-step update tests.
5. Add deterministic 3D benchmark scenes and measure the crossover on target hardware.
6. Compare against the chosen physics backend's own broad phase before deciding whether a custom implementation should serve physics, auxiliary queries, or neither.
7. Select thresholds from measured memory/time budgets, document them, and only then integrate the winning path into movement/projectile/trigger systems.
8. Keep the server's authoritative hit/damage validation separate and unchanged.

## 11. Relationship to BananaBreadRust

This proposal is informed by the separate [BananaBreadRust broad-phase experiment](https://github.com/danimesq/BananaBreadRust/pull/6), which compares a source-style direct-mapped cache, sparse sorted buckets, dense CSR, and generation-stamped direct-address buckets.

That work is a source of algorithmic ideas and benchmark discipline, not a PointBlank implementation or a drop-in 3D library. Its current measurements are synthetic 2D workloads. PointBlankRust must independently validate 3D bounds, map dimensions, physics-backend behavior, entity lifecycles, movement order and target memory budgets.

## 12. References

- [PointBlankRust porting plan](PORTING_PLAN.md): renderer/physics decisions remain open and game/server authority stays separate.
- [Rust Gaming Eclipse integration contract](RUST-GAMING-ECLIPSE.md): PointBlankRust remains the owner of Point Blank gameplay semantics and may consume Foundation services only through validated boundaries.
- [Iroh multiplayer study](IROH-MULTIPLAYER-STUDY.md): transport and authority responsibilities remain separate from client spatial queries.
- [BananaBreadRust PR #6](https://github.com/danimesq/BananaBreadRust/pull/6): motivating 2D experiment and its explicit limitations.
