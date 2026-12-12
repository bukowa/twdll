// Shadow split fix (twdll.tweakers.EnableShadowSplitFix): the sun's shadow cascades are spread over
// the range of view depths the depth buffer analysis measured, read back a few frames late. The game
// (SHADOW_MAP_VIEW::update_shadow_near_far_distances) takes a new range only while the camera moves,
// so at a low frame rate the cascades are fitted to a view several frames old: zooming in, the first
// cascade starts past the nearest geometry and the near shadows flicker; once the camera stops, the
// range kept is one measured before the stop and stays until the camera moves again ("retreat").
//
// While the camera has moved in the last few frames, this takes the analysis's range every frame (as
// the game does on its first frame) and widens it to what the cameras of those frames saw: the depths,
// along the current view, of the corners of each one's frustum slice between the range's ends bound
// the geometry it measured (exact for a zoom; turning widens it down to the near plane). Once the
// camera has been still for as many frames as the history holds, the range taken is one measured at
// the current camera, and the game's own code runs untouched. The editor (Warscape Community Editor)
// does the same, verified there before / after with a scripted fast zoom.
#include "../common/tw.h"
#include "../common/log.h"
#include "game_api.h"
#include "tw_types.h"
#include <MinHook.h>

#include <windows.h>
#include <cmath>
#include <cstdint>
#include <initializer_list>

using twdll::TW_CameraFrustum;
using twdll::TW_ShadowMapView;

namespace {
// The frames the analysis can be late by and still be covered (its readback is about two frames).
constexpr int kHistory = 6;
// The game's own thresholds for "the camera moved" (shadow_split_campaign_min_distance_delta, the
// battle's the same, and shadow_split_min_cosine_angle_delta).
constexpr float kMoveDistance = 0.01f;
constexpr float kTurnCosine   = 0.999998f;

struct Snapshot {
    float eye[3], right[3], up[3], forward[3];
};

using UpdateFn = char(__fastcall*)(TW_ShadowMapView* view, void* edx);
UpdateFn         g_orig = nullptr;
uintptr_t        g_hooked = 0;
const void*      g_view = nullptr;
Snapshot         g_history[kHistory];
int              g_count = 0;

template <typename Fn>
Fn vfunc(void* object, size_t offset) {
    return *reinterpret_cast<Fn*>(*reinterpret_cast<uintptr_t*>(object) + offset);
}

float dot(const float* a, const float* b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
float length(const float* a) { return std::sqrt(dot(a, a)); }

// The main camera's frustum and near plane, through the same calls fn 0x11784c00 makes.
bool take(TW_ShadowMapView* view, Snapshot& s, float& near_plane) {
    if (!view->m_view_context) return false;
    void* camera = vfunc<void*(__thiscall*)(void*)>(view->m_view_context, 0x28)(view->m_view_context);
    if (!camera) return false;
    alignas(16) unsigned char buffer[sizeof(TW_CameraFrustum) + 0x10];
    auto* f = vfunc<const TW_CameraFrustum*(__thiscall*)(void*, void*)>(camera, 0xe8)(camera, buffer);
    if (!f) return false;
    for (int i = 0; i < 3; ++i) {
        s.eye[i]     = f->m_eye[i];
        s.right[i]   = f->m_right[i];
        s.up[i]      = f->m_up[i];
        s.forward[i] = f->m_forward[i];
    }
    near_plane = vfunc<float(__thiscall*)(void*)>(camera, 0x50)(camera);
    return length(s.forward) > 0.0f;
}

bool same_view(const Snapshot& a, const Snapshot& b) {
    const float d[3] = {a.eye[0] - b.eye[0], a.eye[1] - b.eye[1], a.eye[2] - b.eye[2]};
    return length(d) <= kMoveDistance &&
           dot(a.forward, b.forward) / (length(a.forward) * length(b.forward)) >= kTurnCosine;
}

char __fastcall HookedUpdateNearFar(TW_ShadowMapView* view, void* edx) {
    Snapshot now;
    float near_plane = 0.0f;
    if (view->m_force_static || !take(view, now, near_plane)) return g_orig(view, edx);

    if (view != g_view) {
        g_view  = view;
        g_count = 0;
    }
    for (int i = kHistory - 1; i > 0; --i) g_history[i] = g_history[i - 1];
    g_history[0] = now;
    if (g_count < kHistory) ++g_count;

    bool settled = g_count == kHistory;
    for (int i = 1; settled && i < g_count; ++i) settled = same_view(g_history[i], now);
    if (settled) return g_orig(view, edx);

    // No range yet: the game takes the analysis's, as on its first frame, and reports the change.
    view->m_range_min = 0.0f;
    const char changed = g_orig(view, edx);
    const float lo = view->m_range_min, hi = view->m_range_max;
    if (!(hi > lo)) return changed;

    const float inv = 1.0f / length(now.forward);
    const float view_dir[3] = {now.forward[0] * inv, now.forward[1] * inv, now.forward[2] * inv};
    float new_lo = 3.0e38f, new_hi = -3.0e38f;
    for (int k = 0; k < g_count; ++k) {
        const Snapshot& s = g_history[k];
        const float scale = 1.0f / length(s.forward);
        for (float depth : {lo, hi}) {
            for (int corner = 0; corner < 4; ++corner) {
                const float x = (corner & 1) ? 1.0f : -1.0f, y = (corner & 2) ? 1.0f : -1.0f;
                float p[3];
                for (int i = 0; i < 3; ++i)
                    p[i] = s.eye[i] - now.eye[i] + (s.forward[i] + s.right[i] * x + s.up[i] * y) * scale * depth;
                const float z = dot(p, view_dir);
                if (z < new_lo) new_lo = z;
                if (z > new_hi) new_hi = z;
            }
        }
    }
    view->m_range_min = new_lo > near_plane ? new_lo : near_plane;
    view->m_range_max = new_hi > near_plane ? new_hi : near_plane;
    return changed;
}
} // namespace

bool shadow_split_fix_available() { return g_shadow_near_far_update_addr != 0; }

bool install_shadow_split_fix() {
    if (g_hooked) return true;
    if (!g_shadow_near_far_update_addr) return false;
    void* target = reinterpret_cast<void*>(g_shadow_near_far_update_addr);
    MH_STATUS mhs = MH_CreateHook(target, reinterpret_cast<void*>(&HookedUpdateNearFar),
                                  reinterpret_cast<void**>(&g_orig));
    if (mhs != MH_OK) {
        Log("[twdll] MH_CreateHook (update_shadow_near_far_distances) failed (%d)", mhs);
        g_orig = nullptr;
        return false;
    }
    mhs = MH_EnableHook(target);
    if (mhs != MH_OK) {
        Log("[twdll] MH_EnableHook (update_shadow_near_far_distances) failed (%d)", mhs);
        MH_RemoveHook(target);
        g_orig = nullptr;
        return false;
    }
    g_hooked = g_shadow_near_far_update_addr;
    g_view   = nullptr;
    g_count  = 0;
    return true;
}

void remove_shadow_split_fix() {
    if (!g_hooked) return;
    MH_DisableHook(reinterpret_cast<void*>(g_hooked));
    MH_RemoveHook(reinterpret_cast<void*>(g_hooked));
    g_hooked = 0;
    g_orig   = nullptr;
}
