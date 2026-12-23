// Far-distance unit sprites ("imposters"): a box per skeleton (twdll.battle.SetImposterBox) and a sprite for
// attacking elephants (twdll.battle.EnableMountAttackSprites).
//
// IMPOSTER_SCENE_NODE's generator (fn 0x119137e0, vtable slot at 0x11cd0d2c) draws each animated model
// from 8 sides into cells of a shared 1024 px texture. It never measures an animated model: at
// 0x119148a9 it takes one of three constant boxes by the sprite's type (unit, mount, elephant), fits the
// cell to it, and later draws the sprite with the box's bottom on the ground. Nothing clips a model to
// its cell. The boxes are measured from the skeleton's first bone, whose height the animation loader
// subtracts (AF_SUBTRACT_REFERENCE_ROOT_TRANSLATION, 0x1167ec0d), and assume that bone is the hips
// (1.40 m for horse_r2, 2.65 m for elephant). A skeleton whose first bone is on the ground is drawn with
// its feet in the middle of the cell, so its sprite floats; a model larger than the box is drawn over
// the neighbouring cells, so sprites show pieces of other sides and frames.
//
// The hook sits where the three branches meet (0x11914adf), with the chosen box in the generator's
// frame. For a skeleton that has a box here it writes that box instead, moved from "above the ground" to
// "above the first bone" with the height of that bone in the skeleton's reference pose. Every other
// model keeps the game's box.
//
// The sprite shader samples a cell up to its edge, so anything a model puts into the last pixel row of its
// cell shows up at the top of the sprite in the next row. The box therefore has to reach below the lowest
// point of the animations, and the game would lift the sprite by as much, because it draws the bottom of
// the box on the ground. A second hook, in the sprite draw (fn 0x11906fa0, at 0x11907026 where the sprite's
// ground height is loaded), lowers sprites that have a box by the depth of its bottom. It finds them in a
// table the generator hook fills; every IMPOSTER_ENTRY passes the generator before it is drawn, so an
// address the game reuses is always up to date. The draw runs on several threads and only reads the table.
//
// The sprite camera's depth range starts only 5 m in front of the model's origin (z = (z + 5) / 1005),
// which cuts the front off a longer model. While any box is set the range starts at 25 m.
//
// EnableMountAttackSprites: each frame ENTITY_TRACKER (fn 0x104567e0) turns a unit's animation type into one
// of 21 sprite animations. A distant unit whose type has none is not drawn at all. ATTACK, DEFEND and
// COMBAT_IDLE are turned into standing first, but MOUNT_ATTACK_1..5 and ATTACK_OBSTACLE_1..5 are not, so an
// attacking elephant disappears until the animation is over. The hook (0x10456d40, right after the type is
// returned) makes those ten types MISSING_ANIM, which the game shows as standing.
#include "../common/tw.h"
#include "../common/log.h"
#include "game_api.h"
#include "tw_types.h"
#include <MinHook.h>

#include <windows.h>
#include <cstdint>
#include <cstring>

using twdll::TW_Animation;
using twdll::TW_AnimationReferencePose;
using twdll::TW_ImposterEntry;
using twdll::TW_ImposterGeneratorFrame;

namespace {
// The replaced instruction (cmp dword ptr [esp+0x78], 0) in IMPOSTER_BOX_CHOSEN_SIG.
constexpr size_t kHookOffset = 0x0B;
// The two operands in IMPOSTER_DEPTH_RANGE_SIG: 1 / depth and near / depth.
constexpr size_t kDepthScaleOffset = 0x07;
constexpr size_t kDepthNearOffset  = 0x33;
constexpr uint32_t kGameDepth[2] = {0x3A826B7F, 0x3BA3065F};   // 1/1005 and 5/1005 as the game rounds them
constexpr float    kWideDepth[2] = {1.0f / 1025.0f, 25.0f / 1025.0f};

// The replaced instructions (mov ecx, [esi+0x20]; shl ecx, 4) in IMPOSTER_DRAW_GROUND_SIG.
constexpr size_t kDrawHookOffset = 0x1A;
// The replaced instruction (mov [esp+0x15c], eax) in IMPOSTER_ANIMATION_TYPE_SIG.
constexpr size_t kTypeHookOffset = 0x08;

constexpr int kMaxBoxes = 32;

struct SkeletonBox {
    char  skeleton[64];
    float half_size;
    float bottom;
    float top;
    bool  logged;
};
SkeletonBox g_boxes[kMaxBoxes];
int         g_box_count = 0;

void*     g_resume = nullptr;   // MinHook's trampoline: the replaced instruction, then the game's code
uintptr_t g_hooked = 0;
bool      g_depth_patched = false;
void*     g_draw_resume = nullptr;
uintptr_t g_draw_hooked = 0;
void*     g_type_resume = nullptr;
uintptr_t g_type_hooked = 0;
volatile long g_type_replaced = 0;   // units x frames

// How far sprites are lowered: IMPOSTER_ENTRY -> metres, open addressing. A key is never removed while the
// hooks are in, so the draw threads can search without a lock.
constexpr uint32_t kGroundSlots = 1024;   // a power of two; ImposterDrawStub repeats it
constexpr uint32_t kGroundMax   = 768;
uintptr_t volatile g_ground_entries[kGroundSlots];
float volatile     g_ground_offsets[kGroundSlots];
uint32_t           g_ground_count = 0;

void set_ground_offset(const TW_ImposterEntry* entry, float offset) {
    const uintptr_t key = reinterpret_cast<uintptr_t>(entry);
    uint32_t slot = (key >> 4) & (kGroundSlots - 1);
    while (g_ground_entries[slot] != 0 && g_ground_entries[slot] != key) slot = (slot + 1) & (kGroundSlots - 1);
    if (g_ground_entries[slot] == key) {
        g_ground_offsets[slot] = offset;
        return;
    }
    if (offset == 0.0f) return;
    if (g_ground_count >= kGroundMax) {
        if (g_ground_count++ == kGroundMax) Log("[twdll] SetImposterBox: too many models - some sprites are drawn too high");
        return;
    }
    ++g_ground_count;
    g_ground_offsets[slot] = offset;   // before the key: a draw thread may be searching
    MemoryBarrier();
    g_ground_entries[slot] = key;
}

void clear_ground_offsets() {
    for (uint32_t i = 0; i < kGroundSlots; ++i) {
        g_ground_entries[i] = 0;
        g_ground_offsets[i] = 0.0f;
    }
    g_ground_count = 0;
}

SkeletonBox* find_box(const char* skeleton, size_t length) {
    for (int i = 0; i < g_box_count; ++i) {
        if (strlen(g_boxes[i].skeleton) == length && memcmp(g_boxes[i].skeleton, skeleton, length) == 0)
            return &g_boxes[i];
    }
    return nullptr;
}

SkeletonBox* box_for(const TW_ImposterEntry* entry, const TW_Animation* animation) {
    if (!entry->m_variant || !animation || !animation->m_reference_pose) return nullptr;   // no variant: measured by the game
    const TW_AnimationReferencePose* pose = animation->m_reference_pose;
    if (!pose->m_skeleton_name.m_data || !pose->m_key_frame) return nullptr;
    return find_box(pose->m_skeleton_name.m_data, pose->m_skeleton_name.m_len);
}

void __cdecl choose_box(TW_ImposterGeneratorFrame* frame, const TW_ImposterEntry* entry, const TW_Animation* animation) {
    SkeletonBox* box = box_for(entry, animation);
    set_ground_offset(entry, box ? box->bottom : 0.0f);
    if (!box) return;

    const float ground = -animation->m_reference_pose->m_key_frame->m_root_translation[1];
    if (!box->logged) {
        box->logged = true;
        Log("[twdll] SetImposterBox: %s (type %d): height %.2f..%.2f -> %.2f..%.2f, half size %.2f -> %.2f",
            box->skeleton, entry->m_type, frame->m_min_y, frame->m_max_y, ground + box->bottom, ground + box->top,
            frame->m_max_x, box->half_size);
    }
    frame->m_min_x = -box->half_size;
    frame->m_max_x = box->half_size;
    frame->m_min_y = ground + box->bottom;
    frame->m_max_y = ground + box->top;
    frame->m_min_z = -box->half_size;
    frame->m_max_z = box->half_size;
}

// ESI = the IMPOSTER_ENTRY, EDI = the ANIMATION, ESP = the generator's frame.
__declspec(naked) void ImposterBoxStub() {
    __asm {
        pushfd
        pushad
        mov eax, esp
        add eax, 0x24                       // the frame: before pushfd (4) and pushad (0x20)
        sub esp, 0x80
        movups [esp], xmm0
        movups [esp + 0x10], xmm1
        movups [esp + 0x20], xmm2
        movups [esp + 0x30], xmm3
        movups [esp + 0x40], xmm4
        movups [esp + 0x50], xmm5
        movups [esp + 0x60], xmm6
        movups [esp + 0x70], xmm7
        push edi
        push esi
        push eax
        cld
        call choose_box
        add esp, 0x0C
        movups xmm0, [esp]
        movups xmm1, [esp + 0x10]
        movups xmm2, [esp + 0x20]
        movups xmm3, [esp + 0x30]
        movups xmm4, [esp + 0x40]
        movups xmm5, [esp + 0x50]
        movups xmm6, [esp + 0x60]
        movups xmm7, [esp + 0x70]
        add esp, 0x80
        popad
        popfd
        jmp dword ptr [g_resume]
    }
}

// EDX = the IMPOSTER_ENTRY, XMM0 = the sprite's ground height. EAX and ECX are free here, everything else is live.
__declspec(naked) void ImposterDrawStub() {
    __asm {
        mov eax, edx
        shr eax, 4
    next_slot:
        and eax, 0x3FF                      // kGroundSlots - 1
        mov ecx, dword ptr [g_ground_entries + eax * 4]
        cmp ecx, edx
        je found
        inc eax
        test ecx, ecx
        jne next_slot
        jmp dword ptr [g_draw_resume]
    found:
        addss xmm0, dword ptr [g_ground_offsets + eax * 4]
        jmp dword ptr [g_draw_resume]
    }
}

// EAX = the animation type a call has just returned (ECX, EDX and the flags are free).
__declspec(naked) void ImposterTypeStub() {
    __asm {
        lea ecx, [eax - 0x168]              // MOUNT_ATTACK_1..5, ATTACK_OBSTACLE_1..5
        cmp ecx, 10
        jae done
        xor eax, eax                        // MISSING_ANIM: shown as standing
        lock inc dword ptr [g_type_replaced]
    done:
        jmp dword ptr [g_type_resume]
    }
}

bool write_depth_range(const void* from, const void* to) {   // two 32-bit values each
    uint8_t* site = reinterpret_cast<uint8_t*>(g_imposter_depth_range_addr);
    const uint8_t* old_values = static_cast<const uint8_t*>(from);
    const uint8_t* new_values = static_cast<const uint8_t*>(to);
    if (memcmp(site + kDepthScaleOffset, old_values, 4) != 0 || memcmp(site + kDepthNearOffset, old_values + 4, 4) != 0) {
        Log("[twdll] SetImposterBox: unexpected depth range constants - not patched");
        return false;
    }
    const size_t length = kDepthNearOffset + 4;
    DWORD old_protect = 0;
    if (!VirtualProtect(site, length, PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] SetImposterBox: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    memcpy(site + kDepthScaleOffset, new_values, 4);
    memcpy(site + kDepthNearOffset, new_values + 4, 4);
    VirtualProtect(site, length, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), site, length);
    return true;
}

bool add_hook(uintptr_t address, void (*stub)(), void** resume, uintptr_t* hooked, const char* name) {
    void* target = reinterpret_cast<void*>(address);
    MH_STATUS mhs = MH_CreateHook(target, reinterpret_cast<void*>(stub), resume);
    if (mhs != MH_OK) {
        Log("[twdll] MH_CreateHook (%s) failed (%d)", name, mhs);
        return false;
    }
    mhs = MH_EnableHook(target);
    if (mhs != MH_OK) {
        Log("[twdll] MH_EnableHook (%s) failed (%d)", name, mhs);
        MH_RemoveHook(target);
        return false;
    }
    *hooked = address;
    return true;
}

void drop_hook(uintptr_t* hooked) {
    if (!*hooked) return;
    MH_DisableHook(reinterpret_cast<void*>(*hooked));
    MH_RemoveHook(reinterpret_cast<void*>(*hooked));
    *hooked = 0;
}

bool install_hook() {
    if (g_hooked) return true;
    clear_ground_offsets();
    // The draw first: a box without it would lift its sprites
    if (!add_hook(g_imposter_draw_ground_addr + kDrawHookOffset, &ImposterDrawStub, &g_draw_resume, &g_draw_hooked, "imposter draw") ||
        !add_hook(g_imposter_box_chosen_addr + kHookOffset, &ImposterBoxStub, &g_resume, &g_hooked, "imposter box")) {
        return false;
    }
    g_depth_patched = write_depth_range(kGameDepth, kWideDepth);   // without it only long models lose their front
    return true;
}
} // namespace

bool imposter_boxes_available() {
    return g_imposter_box_chosen_addr != 0 && g_imposter_depth_range_addr != 0 && g_imposter_draw_ground_addr != 0;
}

void remove_imposter_boxes() {
    g_box_count = 0;
    drop_hook(&g_hooked);
    drop_hook(&g_draw_hooked);
    if (g_depth_patched) {
        write_depth_range(kWideDepth, kGameDepth);
        g_depth_patched = false;
    }
}

void clear_imposter_box(const char* skeleton) {
    SkeletonBox* box = find_box(skeleton, strlen(skeleton));
    if (!box) return;
    *box = g_boxes[--g_box_count];
    if (g_box_count == 0) remove_imposter_boxes();
}

bool set_imposter_box(const char* skeleton, float half_size, float bottom, float top) {
    const size_t length = strlen(skeleton);
    SkeletonBox* box = find_box(skeleton, length);
    if (!box) {
        if (g_box_count >= kMaxBoxes || length == 0 || length >= sizeof(g_boxes[0].skeleton)) {
            Log("[twdll] SetImposterBox: no room for '%s' (at most %d skeletons)", skeleton, kMaxBoxes);
            return false;
        }
        box = &g_boxes[g_box_count];
        memcpy(box->skeleton, skeleton, length + 1);
    }
    box->half_size = half_size;
    box->bottom    = bottom;
    box->top       = top;
    box->logged    = false;
    if (box == &g_boxes[g_box_count]) ++g_box_count;
    if (install_hook()) return true;
    remove_imposter_boxes();
    return false;
}

bool mount_attack_sprites_available() {
    return g_imposter_animation_type_addr != 0;
}

bool install_mount_attack_sprites() {
    if (g_type_hooked) return true;
    g_type_replaced = 0;
    return add_hook(g_imposter_animation_type_addr + kTypeHookOffset, &ImposterTypeStub, &g_type_resume, &g_type_hooked, "mount attack sprites");
}

void remove_mount_attack_sprites() {
    if (!g_type_hooked) return;
    drop_hook(&g_type_hooked);
    Log("[twdll] EnableMountAttackSprites: removed, %ld animation lookups corrected", g_type_replaced);
}
