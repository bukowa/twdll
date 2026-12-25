// Shadow depth clamp (twdll.tweakers.EnableShadowDepthClamp): each sun shadow cascade is drawn into a
// light box that starts only shadow_cam_depth_offset_battle (150 units) sunward of the cascade's slice
// of the view, and the shadow rasterizers clip depth there. A caster taller than that above the slice
// (a mountain over a valley) is clipped out of the near cascades, and its shadow ends in a straight
// line where the next cascade begins.
//
// Every shadow rasterizer (vtable 0x11c8bb30) gets its depth bias when it is created: fn 0x11767500
// calls fn 0x11784690, which calls fn 0x117846d0 (this hook) to write g_new_depth_bias (+0x14) and
// g_new_slope_scale_depth_bias (+0x1c) into its description, then makes the device state from the
// description at +0x08 (a D3D11_RASTERIZER_DESC; base description fn 0x116e4af0 sets DepthClipEnable,
// +0x20, to 1). The hook clears DepthClipEnable after the bias is written: a caster past the box's
// sunward face is drawn at depth 0 (clamped) and still shades the slice. The boxes' depth, and so the
// bias in units, stay the game's. Only shadow rasterizers pass through this function.
//
// The fix takes effect for the rasterizers created while the hook is on; those made earlier keep the
// game's depth clip until the engine creates them again. Removing the hook does not revert states
// already created (display only). The editor (Warscape Community Editor) does the same, verified there
// on middle_men_city_hornburg.
#include "../common/tw.h"
#include "../common/log.h"
#include "game_api.h"
#include <MinHook.h>

#include <windows.h>
#include <cstdint>

namespace {
// The description's DepthClipEnable (+0x08 D3D11_RASTERIZER_DESC, its field at +0x18).
constexpr uintptr_t kDepthClipEnable = 0x20;
// Calls logged, so the log shows whether the rasterizers are created after the hook went in.
constexpr int kLogCalls = 8;

using SetBiasFn = void(__fastcall*)(void* self, void* edx, void* rasterizer);
SetBiasFn g_orig   = nullptr;
uintptr_t g_hooked = 0;
int       g_calls  = 0;

void __fastcall HookedSetBias(void* self, void* edx, void* rasterizer) {
    g_orig(self, edx, rasterizer);
    if (!rasterizer) return;
    auto* clip = reinterpret_cast<int32_t*>(reinterpret_cast<uintptr_t>(rasterizer) + kDepthClipEnable);
    const int32_t was = *clip;
    *clip = 0;
    if (g_calls < kLogCalls) {
        ++g_calls;
        Log("[twdll] EnableShadowDepthClamp: shadow rasterizer %p depth clip %d -> 0", rasterizer, was);
    }
}
} // namespace

bool shadow_depth_clamp_available() { return g_shadow_rasterizer_bias_addr != 0; }

bool install_shadow_depth_clamp() {
    if (g_hooked) return true;
    if (!g_shadow_rasterizer_bias_addr) return false;
    void* target = reinterpret_cast<void*>(g_shadow_rasterizer_bias_addr);
    MH_STATUS mhs = MH_CreateHook(target, reinterpret_cast<void*>(&HookedSetBias), reinterpret_cast<void**>(&g_orig));
    if (mhs != MH_OK) {
        Log("[twdll] MH_CreateHook (shadow rasterizer bias) failed (%d)", mhs);
        g_orig = nullptr;
        return false;
    }
    mhs = MH_EnableHook(target);
    if (mhs != MH_OK) {
        Log("[twdll] MH_EnableHook (shadow rasterizer bias) failed (%d)", mhs);
        MH_RemoveHook(target);
        g_orig = nullptr;
        return false;
    }
    g_hooked = g_shadow_rasterizer_bias_addr;
    g_calls  = 0;
    return true;
}

void remove_shadow_depth_clamp() {
    if (!g_hooked) return;
    MH_DisableHook(reinterpret_cast<void*>(g_hooked));
    MH_RemoveHook(reinterpret_cast<void*>(g_hooked));
    g_hooked = 0;
    g_orig   = nullptr;
}
