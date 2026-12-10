# Warscape Battle Message Reporter & Pub-Sub Event System (`attila_linux_64`)

- **Binary:** `attila_linux_64` (`Attila`, ELF64, x86-64 SysV ABI, DWARF v4)
- **SHA256:** `217e14350c26d5edfd4e4205516b3498e45e4b6c675923c0e0b0df7190fd8784`
- **Verification:** `attila_linux_64` DWARF v4 & Ghidra decompiled pseudocode
- **Namespaces:** `EMPIREBATTLE`, `EMPIREUTILITY`
- **Core Classes:** `EMPIREBATTLE::MESSAGE_REPORTER`, `EMPIREUTILITY::BATTLE_SAFER_REPORTER<T>`, `EMPIREUTILITY::BATTLE_SAFER_LISTENER<T>`, `EMPIREUTILITY::SAFER_REPORTER<T>`, `EMPIREUTILITY::SAFER_LISTENER<T>`

---

## 1. Executive Summary

This document records the verified `attila_linux_64` object layouts, virtual method tables, two-phase dispatch lifecycle, calling sites, and per-frame operation counts of the Warscape battle messaging pipeline (`EMPIREBATTLE::MESSAGE_REPORTER`), focusing on `ENTITY_HIT_MESSAGE`. All offsets, sizes, and virtual addresses below are strictly `ELF64` (`LP64`) facts from `attila_linux_64`.

---

## 2. Object Layout & Structural Architecture

The Warscape engine utilizes a centralized event bus (`MESSAGE_REPORTER`) to decouple tactical simulation subsystems (physics, sound, VFX, animations, script interface).

### 2.1 The 173-Base Multiple Inheritance Hierarchy

Rather than dynamic dispatch (e.g. `std::unordered_map<TypeId, ListenerList>`), Creative Assembly implemented this bus via **multiple inheritance** across **173 template instantiations** of `EMPIREUTILITY::BATTLE_SAFER_REPORTER<MessageType>`.

- **Total Object Size:** 8,344 bytes (`0x2098`).
- **Base Class Count:** 175 base classes:
  - `offset 0x0000`: `EMPIREBATTLE::MESSAGE_REPORTER_BASE` (32 bytes)
  - `offset 0x0020`: `EMPIREBATTLE::BATTLE_ENV_MODEL_ACCESS` (8 bytes)
  - `offset 0x0028` – `offset 0x2088`: 173 distinct `EMPIREUTILITY::BATTLE_SAFER_REPORTER<T>` sub-objects (each 48 bytes / `0x30`).
- **Constructor Size:** Because each base class contains a secondary vtable pointer (`_vptr`) and an intrusive doubly-linked list (`m_listeners`), the constructor `EMPIREBATTLE::MESSAGE_REPORTER::MESSAGE_REPORTER` (`0x5e5860`) contains **94,398 lines of decompiled C** solely initializing secondary vtable pointers and sentinel list nodes (`fake_node`).

### 2.2 Navigation Path from Global Root

Any subsystem reaches `MESSAGE_REPORTER` through the standard model hierarchy:

```text
BATTLE_ROOT / BATTLE_ENV (this->m_battle_env.m_object)
  └── m_battle_model.m_object (BATTLE_MODEL)
        └── m_message_reporter.m_object (MESSAGE_REPORTER*)
              ├── [offset +0x0028] BATTLE_SAFER_REPORTER<REPORT_HUMAN_PLAYER_LEFT>
              ├── [offset +0x0058] BATTLE_SAFER_REPORTER<REPORT_BATTLE_TICK>
              ├── [offset +0x0088] BATTLE_SAFER_REPORTER<BUILDING_HIT_MESSAGE>
              ├── [offset +0x0148] BATTLE_SAFER_REPORTER<ENTITY_HIT_MESSAGE>
              ├── [offset +0x01a8] BATTLE_SAFER_REPORTER<SOUND_WEAPON_HIT_MESSAGE>
              └── ... 168 additional reporters
```

---

## 3. Class Definitions & Memory Layouts

### 3.1 `EMPIREUTILITY::BATTLE_SAFER_REPORTER<T>` (Size: 48 bytes / `0x30`)

Inherits from `EMPIREUTILITY::SAFER_REPORTER<T>`:

| Offset | Field Name | Type | Description |
| :--- | :--- | :--- | :--- |
| `+0x00` | `_vptr` | `void**` | Secondary vtable pointer for this message type |
| `+0x08` | `m_listeners.m_head` | `NODE*` | Pointer to first listener node in intrusive linked list |
| `+0x10` | `m_listeners.m_fake_node` | `NODE` (16 B) | Sentinel / terminator node (`m_previous`, `m_next`) |
| `+0x20` | `m_postponed_messages` | `std::vector<T>` | Dynamic array of messages deferred to end-of-tick |

#### Secondary VTable Layout for `BATTLE_SAFER_REPORTER<T>`
- **`Slot 0` (`+0x00`):** `virtual void issue_postponed_messages()`
- **`Slot 1` (`+0x08`):** `virtual void ~BATTLE_SAFER_REPORTER() [deleting]`
- **`Slot 2` (`+0x10`):** `virtual void ~BATTLE_SAFER_REPORTER() [complete]`
- **`Slot 3` (`+0x18`):** `virtual void notify_listeners(const T& message)`

### 3.2 `EMPIREUTILITY::BATTLE_SAFER_LISTENER<T>` (Size: 40 bytes / `0x28`)

Subscribed components inherit from `BATTLE_SAFER_LISTENER<T>`:

| Offset | Field Name | Type | Description |
| :--- | :--- | :--- | :--- |
| `+0x00` | `_vptr` | `void**` | VTable pointer |
| `+0x08` | `m_reporters` | `LIST` (24 B) | Intrusive list of subscribed reporters |
| `+0x20` | `m_immediate_notify` | `bool` | `true` = execute synchronously; `false` = defer to postponed |

#### VTable Layout for `BATTLE_SAFER_LISTENER<T>`
- **`Slot 0` (`+0x00`):** `virtual ~BATTLE_SAFER_LISTENER()`
- **`Slot 1` (`+0x08`):** `virtual ~BATTLE_SAFER_LISTENER_deleting()`
- **`Slot 2` (`+0x10`):** `virtual void notify(const T& message)`
- **`Slot 3` (`+0x18`):** `virtual bool immediate_notify() const`

---

## 4. `ENTITY_HIT_MESSAGE` Subsystem

`ENTITY_HIT_MESSAGE` is the highest-frequency message in the battle engine, triggered whenever an arrow, bolt, stone, javelin, artillery shell, or shockwave strikes a unit.

### 4.1 Struct Definition (Size: 56 bytes / `0x38`)

```cpp
struct ENTITY_HIT_MESSAGE {
    const PROJECTILE_RECORD& record;         // +0x00: DB parameters of projectile
    const ENTITY&            entity;         // +0x08: Specific soldier hit
    UTILITYLIB::VECTOR_3     position;       // +0x10: 3D hit position (X, Y, Z)
    UTILITYLIB::VECTOR_3     velocity;       // +0x1c: 3D projectile velocity vector
    AUDIO_MATERIAL           material;       // +0x28: Flesh, armor, shield, wood, etc.
    float                    sound_delay;    // +0x2c: Audio delay offset
    bool                     kill;           // +0x30: True if fatal damage
    bool                     from_artillery; // +0x31: True if siege weapon / onager
    bool                     impact_vfx;     // +0x32: True if blood/sparks enabled
};
```

### 4.2 Calling Sites in the Simulation Engine

`ENTITY_HIT_MESSAGE` dispatch is invoked from two primary combat locations:

1. **`EMPIREBATTLE::PROJECTILE::update_collisions` (`0x8f0260`):**
   - Evaluates projectile raycasts against collision proxies and bounding boxes.
   - At line ~894 and line ~1484:
     ```cpp
     pMVar14 = this->m_battle_env.m_object->m_battle_model.m_object->m_message_reporter.m_object;
     auto* reporter = (BATTLE_SAFER_REPORTER<ENTITY_HIT_MESSAGE>*)&pMVar14->_vptr_SAFER_REPORTER_BASE_148;
     reporter->notify_listeners(hit_message);
     ```
2. **`EMPIREBATTLE::PROJECTILE::apply_shockwave` (`0x8f5bc0`):**
   - Evaluates area-of-effect explosive radius for artillery, catapult stones, and bombs.
   - Loops over all entities inside the blast radius (`line_radius`) and invokes `reporter->notify_listeners(hit_message)` for every affected entity in an uninterrupted loop.

### 4.3 The 6 Registered Subsystems & Their Immediate Modes

| Subsystem Class | Address of `notify()` | `m_immediate_notify` Setting | Internal Behavior in `notify()` |
| :--- | :--- | :--- | :--- |
| **`EFFECTS_DISPLAY`** | `0x9ee460` | **`false`** (Deferred) | Appends to internal `vector<ENTITY_HIT_MESSAGE>`. Later consumed by `model_updated` (`0x9eb660`) to spawn particles. |
| **`ENTITY_DISPLAY`** | `0xa5b3d0` | **`false`** (Deferred) | Checks `impact_vfx`. Appends to internal `vector`. Later consumed by `model_updated` (`0xa4ea50`) for flinch/ragdoll. |
| **`SOUND_MANAGER_IMP`** | `0xb1d820` | **`false`** (Deferred) | Triggers Audiokinetic Wwise audio events (`play_projectile_impact_event`, `0x10fc42e7` / `0x9fe3d903`). |
| **`BATTLE_EDITOR_SCRIPT_INTERFACE`** | `0xcc6760` | **`false`** (Deferred) | Unconditionally allocates `CA::String("Entity Hit")` and pushes to `m_command_event_q`. |
| **`SIEGE_TOWER_TRACKER`** | `0xb095a0` | **`false`** (Deferred) | Updates siege tower damage audio tracking. |
| **`FAUNA_CIVILIAN_MANAGER`** | `0xb4d2b0` | **`true`** (Immediate) | Triggers ambient fauna/civilian scatter routines if civilians are present on the battle map. |

---

## 5. Two-Phase Dispatch Cycle & Observed Runtime Cost

### Phase 1: `notify_listeners` (`0x68ea30`)

When a projectile collision occurs:
```c
void BATTLE_SAFER_REPORTER<ENTITY_HIT_MESSAGE>::notify_listeners(
    BATTLE_SAFER_REPORTER<ENTITY_HIT_MESSAGE> *this,
    ENTITY_HIT_MESSAGE *a)
{
  // 1. Snapshot listeners to prevent iterator invalidation
  if (pNVar8 != (NODE *)pFVar1) {
    do {
      // Dynamic heap allocation for EVERY listener on EVERY hit
      EVar5.m_member = CA::custom_malloc(0x18, PROCESS);
      (EVar5.m_member)->m_data = pNVar8->m_data;
      // ... insert into temporary linked list 'listeners' ...
      pNVar8 = pNVar8->m_next;
    } while (pNVar8 != (NODE *)pFVar1);

    // 2. Iterate snapshot
    if (listeners.m_head_and_allocator.m_member != (NODE *)pFVar2) {
      EVar5.m_member = listeners.m_head_and_allocator.m_member;
      bVar7 = false;
      do {
        plVar3 = (EVar5.m_member)->m_data;
        // Call virtual immediate_notify() (Slot 3 / +0x18)
        cVar4 = (**(code **)(*plVar3 + 0x18))(plVar3);
        bVar6 = true;
        if (cVar4 != '\0') {
          // If immediate: call virtual notify() (Slot 2 / +0x10)
          (**(code **)(*plVar3 + 0x10))(plVar3, a);
          CA::check_fp_state(true);
          bVar6 = bVar7;
        }
        EVar5.m_member = (EVar5.m_member)->m_next;
        bVar7 = bVar6;
      } while (EVar5.m_member != (NODE *)pFVar2);

      // 3. If any listener returned immediate_notify() == false:
      if (bVar6) {
        CA_STD::VECTOR<ENTITY_HIT_MESSAGE>::push_back(&this->m_postponed_messages, a);
      }
    }
  }

  // 4. Free every snapshot node from heap
  node = listeners.m_head_and_allocator.m_member;
  while (node != (NODE *)pFVar2) {
    pNVar8 = node->m_next;
    CA::custom_free(node);
    node = pNVar8;
  }
}
```

### Phase 2: `issue_postponed_messages` (`0x68e960`)

At the end of the simulation tick, `MESSAGE_REPORTER::issue_postponed_messages_for_all_reporters` (`0x63ef70`) iterates through all 173 reporters and invokes `issue_postponed_messages`:

```c
void BATTLE_SAFER_REPORTER<ENTITY_HIT_MESSAGE>::issue_postponed_messages(
    BATTLE_SAFER_REPORTER<ENTITY_HIT_MESSAGE> *this)
{
  uint uVar4 = this->m_postponed_messages.m_size;
  if (uVar4 != 0) {
    ENTITY_HIT_MESSAGE *pEVar5 = this->m_postponed_messages.m_elements;
    NODE *fake_node = &this->m_listeners.m_fake_node;
    ENTITY_HIT_MESSAGE *msg = pEVar5;

    // O(N * M) nested loop walking linked list for every message
    do {
      NODE *curr = this->m_listeners.m_head_and_allocator.m_member;
      if (curr != fake_node) {
        do {
          long *vptr = curr->m_data;
          // Virtual call: immediate_notify()
          char is_immediate = (**(code **)(*vptr + 0x18))(vptr);
          if (is_immediate == 0) {
            // Virtual call: notify(msg)
            (**(code **)(*vptr + 0x10))(vptr, msg);
          }
          curr = curr->m_next;
        } while (curr != fake_node);
      }
      msg++;
    } while (msg != pEVar5 + this->m_postponed_messages.m_size);
  }
  this->m_postponed_messages.m_size = 0; // Cleared without deallocating buffer capacity
}
```

### Phase 3: Secondary Subsystem Overhead

When `notify()` is called during Phase 2:
1. **`BATTLE_EDITOR_SCRIPT_INTERFACE::notify` (`0xcc6760`):**
   ```cpp
   COMMAND_EVENT_ENTRY command_event;
   CA::String::String(&command_event.m_name, "Entity Hit"); // heap allocation
   command_event.m_unit = ENTITY::unit(evt->entity);
   this->m_command_event_q.push_back(command_event);        // vector push
   CA::String::~String(&command_event.m_name);
   ```
   In `BATTLE_EDITOR_SCRIPT_INTERFACE::update_command_q_events` (`0xcc4f90`), the queue is processed only if `m_command_event_handler` is non-empty (empty in standard campaign/custom battles).
2. **`EFFECTS_DISPLAY` and `ENTITY_DISPLAY`:** Both maintain independent `std::vector<ENTITY_HIT_MESSAGE>` buffers, copying each hit message three times (`m_postponed_messages` -> `effects.messages` + `entity.messages`).

---

## 6. Quantitative Per-Frame Operation Counts

For a single frame where an artillery blast hits `80` soldiers simultaneously (6 listeners subscribed):
- **Phase 1 heap allocations:** `80 * 6 = 480` calls to `CA::custom_malloc(0x18, PROCESS)`.
- **Phase 1 heap deallocations:** `80 * 6 = 480` calls to `CA::custom_free` (**`960` heap operations/frame**).
- **Virtual dispatches:** `480` calls to `immediate_notify()` in Phase 1 + `480` in Phase 2 (**`960` indirect calls**).
- **Script queue allocations:** `80` `CA::String("Entity Hit")` constructions pushed into `m_command_event_q`.

---

## 7. Symbol & Address Index (`attila_linux_64`)

| Symbol Name | ELF64 VA | Linkage Symbol / Mangled Name |
| :--- | :--- | :--- |
| `MESSAGE_REPORTER::MESSAGE_REPORTER` | `0x5e5860` | `_ZN12EMPIREBATTLE16MESSAGE_REPORTERC1EPNS_23BATTLE_ENV_MODEL_ACCESSE` |
| `MESSAGE_REPORTER::~MESSAGE_REPORTER` | `0x68ba30` | `_ZN12EMPIREBATTLE16MESSAGE_REPORTERD1Ev` |
| `issue_postponed_messages_for_all_reporters` | `0x63ef70` | `_ZN12EMPIREBATTLE16MESSAGE_REPORTER41issue_postponed_messages_for_all_reportersEv` |
| `PROJECTILE::update_collisions` | `0x8f0260` | `_ZN12EMPIREBATTLE10PROJECTILE17update_collisionsERKNS_10COLLISIONS12INTERSECTIONERKN10UTILITYLIB8VECTOR_3ES8_` |
| `PROJECTILE::apply_shockwave` | `0x8f5bc0` | `_ZN12EMPIREBATTLE10PROJECTILE15apply_shockwaveEfRKN10UTILITYLIB27CONST_SAFE_PTR_VECTORINS_6ENTITYEN6CA_STD9ALLOCATORIPS3_EEEE` |
| `BATTLE_SAFER_REPORTER<ENTITY_HIT>::notify_listeners` | `0x68ea30` | `_ZN13EMPIREUTILITY21BATTLE_SAFER_REPORTERIN12EMPIREBATTLE18ENTITY_HIT_MESSAGEEE16notify_listenersERKS2_` |
| `BATTLE_SAFER_REPORTER<ENTITY_HIT>::issue_postponed` | `0x68e960` | `_ZN13EMPIREUTILITY21BATTLE_SAFER_REPORTERIN12EMPIREBATTLE18ENTITY_HIT_MESSAGEEE24issue_postponed_messagesEv` |
| `EFFECTS_DISPLAY::notify(ENTITY_HIT)` | `0x9ee460` | `_ZN12EMPIREBATTLE15EFFECTS_DISPLAY6notifyERKNS_18ENTITY_HIT_MESSAGEE` |
| `ENTITY_DISPLAY::notify(ENTITY_HIT)` | `0xa5b3d0` | `_ZN12EMPIREBATTLE14ENTITY_DISPLAY6notifyERKNS_18ENTITY_HIT_MESSAGEE` |
| `SOUND_MANAGER_IMP::notify(ENTITY_HIT)` | `0xb1d820` | `_ZN12EMPIREBATTLE17SOUND_MANAGER_IMP6notifyERKNS_18ENTITY_HIT_MESSAGEE` |
| `BATTLE_EDITOR_SCRIPT_INTERFACE::notify(ENTITY_HIT)` | `0xcc6760` | `_ZN12EMPIREBATTLE30BATTLE_EDITOR_SCRIPT_INTERFACE6notifyERKNS_18ENTITY_HIT_MESSAGEE` |
| `FAUNA_CIVILIAN_MANAGER::notify(ENTITY_HIT)` | `0xb4d2b0` | `_ZN12EMPIREBATTLE22FAUNA_CIVILIAN_MANAGER6notifyERKNS_18ENTITY_HIT_MESSAGEE` |
| `BATTLE_SAFER_REPORTER<ENTITY_HIT> VTable` | `0x37a1070` | `_ZTVN13EMPIREUTILITY21BATTLE_SAFER_REPORTERIN12EMPIREBATTLE18ENTITY_HIT_MESSAGEEEE` |
