#pragma once
#include <stdint.h>

#define UNITY_PLAYER "com/unity3d/player/UnityPlayer"
#define UNITY_ACTIVITY "com/unity3d/player/UnityPlayerActivity"
#define UNITY_LIB_DIR "/lib/armeabi-v7a"

uint32_t jni_native(const char *cls, const char *name, const char *sig);
uint32_t jni_unity_context(uint32_t player);
int jni_is_surface(uint32_t obj);
uint32_t unity_window(int width, int height);
