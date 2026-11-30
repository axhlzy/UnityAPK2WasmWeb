// Unity's Android graphics ABI over the browser-owned WebGL2 canvas.
#if defined(UNITY_BUILD) && defined(__EMSCRIPTEN__)
#include "rt.h"
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl3.h>
#include <emscripten.h>
#include <emscripten/html5_webgl.h>
#include <emscripten/threading.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

// Android hardware-buffer/native-window pixel format IDs.
enum { WINDOW_RGBA_8888 = 1, WINDOW_RGBX_8888 = 2, WINDOW_RGB_565 = 4 };

static EMSCRIPTEN_WEBGL_CONTEXT_HANDLE webgl;
static EmscriptenWebGLContextAttributes webgl_attrs;
static GLint red, green, blue, alpha, depth, stencil, samples, sample_buffers;
static GLenum pbuffer_color, pbuffer_depth;
static GLint pbuffer_limit;
// Older Emscripten releases do not return renderViaOffscreenBackBuffer from
// emscripten_webgl_get_context_attributes. Inspect the created backing, not the request.
EM_JS(int, host_uses_backbuffer, (void), { return !!(GL.currentContext && GL.currentContext.defaultFbo); });
static int host_backbuffer;
static int host_etc2;
EM_JS(int, host_supports_etc2, (void), {
  const gl = GL.currentContext.GLctx;
  gl.getExtension("WEBGL_compressed_texture_etc");
  return gl.getParameter(gl.COMPRESSED_TEXTURE_FORMATS).includes(0x9278);
});
int unity_webgl_has_etc2(void) { return host_etc2; }
static EGLint visual;
static _Atomic uint64_t canvas_size, window_size;
static _Atomic unsigned window_refs = 1; // The browser owns the last reference.
#define WINDOW ((uint32_t)(uintptr_t)&window_refs)
#define DISPLAY ((uint32_t)(uintptr_t)&webgl)
#define CONFIG ((uint32_t)(uintptr_t)&visual)

static pthread_mutex_t egl_lock = PTHREAD_MUTEX_INITIALIZER;
static int initialized, context_used, has_owner;
static pthread_t owner;
typedef struct { uint32_t handle; EGLint width, height, largest; } egl_surface_t; // width == 0 for a window
static egl_surface_t surface;
static uint32_t context, next_handle = 1;
static _Thread_local uint32_t bound_context;
static _Thread_local egl_surface_t bound_surface;
static _Thread_local GLuint bound_pbuffer;
// GL backing belongs to the single host context and is touched only by its EGL owner.
static struct { uint32_t handle; GLuint fbo, color, depth; } pbuffer;
static _Thread_local EGLint last_error = EGL_SUCCESS;

static uint64_t size_pair(int width, int height) {
  return ((uint64_t)(uint32_t)height << 32) | (uint32_t)width;
}

uint32_t unity_window(int width, int height) {
  if (width <= 0 || height <= 0) return 0;
  if (!webgl) {
    EMSCRIPTEN_WEBGL_CONTEXT_HANDLE current = emscripten_webgl_get_current_context();
    if (!current || emscripten_webgl_get_context_attributes(current, &webgl_attrs) != EMSCRIPTEN_RESULT_SUCCESS ||
        webgl_attrs.majorVersion != 2 || emscripten_is_webgl_context_lost(current)) return 0;
    // Called once at creation, with the actual WebGL default framebuffer bound.
    host_backbuffer = emscripten_is_main_runtime_thread() ? host_uses_backbuffer() :
        emscripten_sync_run_in_main_runtime_thread(EM_FUNC_SIG_I, host_uses_backbuffer);
    host_etc2 = emscripten_is_main_runtime_thread() ? host_supports_etc2() :
        emscripten_sync_run_in_main_runtime_thread(EM_FUNC_SIG_I, host_supports_etc2);
    glGetIntegerv(GL_RED_BITS, &red);
    glGetIntegerv(GL_GREEN_BITS, &green);
    glGetIntegerv(GL_BLUE_BITS, &blue);
    glGetIntegerv(GL_ALPHA_BITS, &alpha);
    glGetIntegerv(GL_DEPTH_BITS, &depth);
    glGetIntegerv(GL_STENCIL_BITS, &stencil);
    glGetIntegerv(GL_SAMPLES, &samples);
    glGetIntegerv(GL_SAMPLE_BUFFERS, &sample_buffers);
    if (red == 8 && green == 8 && blue == 8)
      visual = alpha == 8 ? WINDOW_RGBA_8888 : alpha == 0 ? WINDOW_RGBX_8888 : 0;
    else if (red == 5 && green == 6 && blue == 5 && alpha == 0)
      visual = WINDOW_RGB_565;
    if (visual && !samples && !sample_buffers) {
      pbuffer_color = visual == WINDOW_RGBA_8888 ? GL_RGBA8 :
                      visual == WINDOW_RGBX_8888 ? GL_RGB8 : GL_RGB565;
      if (stencil == 8 && depth == 24) pbuffer_depth = GL_DEPTH24_STENCIL8;
      else if (stencil == 8 && !depth) pbuffer_depth = GL_STENCIL_INDEX8;
      else if (!stencil && depth == 16) pbuffer_depth = GL_DEPTH_COMPONENT16;
      else if (!stencil && depth == 24) pbuffer_depth = GL_DEPTH_COMPONENT24;
      else if (!stencil && depth == 32) pbuffer_depth = GL_DEPTH_COMPONENT32F;
      if (pbuffer_depth || (!stencil && !depth))
        glGetIntegerv(GL_MAX_RENDERBUFFER_SIZE, &pbuffer_limit);
    }
    webgl = current;
  }
  uint64_t size = size_pair(width, height);
  atomic_store(&canvas_size, size);
  atomic_store(&window_size, size);
  return WINDOW;
}

static int valid_window(uint32_t handle) { return webgl && handle == WINDOW; }
static void window_acquire(void) { atomic_fetch_add(&window_refs, 1); }
static void window_release(void) {
  unsigned refs = atomic_load(&window_refs);
  while (refs > 1 && !atomic_compare_exchange_weak(&window_refs, &refs, refs - 1)) {}
}

int jni_is_surface(uint32_t object);
void imp_ANativeWindow_fromSurface(void) {
  if (!webgl || !ARG(0) || !jni_is_surface(ARG(1))) { RET(0); return; }
  window_acquire();
  RET(WINDOW);
}
void imp_ANativeWindow_acquire(void) { if (valid_window(ARG(0))) window_acquire(); }
void imp_ANativeWindow_release(void) { if (valid_window(ARG(0))) window_release(); }
void imp_ANativeWindow_getWidth(void) {
  RET(valid_window(ARG(0)) ? (uint32_t)atomic_load(&window_size) : (uint32_t)-EINVAL);
}
void imp_ANativeWindow_getHeight(void) {
  RET(valid_window(ARG(0)) ? (uint32_t)(atomic_load(&window_size) >> 32) : (uint32_t)-EINVAL);
}
void imp_ANativeWindow_getFormat(void) { RET(valid_window(ARG(0)) && visual ? visual : -EINVAL); }
void imp_ANativeWindow_setBuffersGeometry(void) {
  int32_t width = ARG(1), height = ARG(2), format = ARG(3);
  if (!valid_window(ARG(0)) || width < 0 || height < 0 || (!width != !height) ||
      (format && format != visual)) { RET(-EINVAL); return; }
  uint64_t size = width ? size_pair(width, height) : atomic_load(&canvas_size);
  if (size != atomic_load(&window_size)) {
    if (emscripten_set_canvas_element_size("#canvas", (int)(uint32_t)size, (int)(size >> 32)) != EMSCRIPTEN_RESULT_SUCCESS) {
      RET(-EIO); return;
    }
    atomic_store(&window_size, size);
  }
  RET(0);
}

static void egl_fail(EGLint error) {
  if (getenv("GL_DEBUG")) fprintf(stderr, "[egl] error 0x%x, guest lr=0x%x\n", error, g_r[14] - B);
  last_error = error;
  RET(EGL_FALSE);
}
static int check_display(uint32_t display, int require_init) {
  if (!webgl || display != DISPLAY) { egl_fail(EGL_BAD_DISPLAY); return 0; }
  if (require_init) {
    pthread_mutex_lock(&egl_lock);
    int ready = initialized;
    pthread_mutex_unlock(&egl_lock);
    if (!ready) { egl_fail(EGL_NOT_INITIALIZED); return 0; }
  }
  return 1;
}

void imp_eglGetDisplay(void) {
  if (!webgl || ARG(0)) { egl_fail(EGL_BAD_PARAMETER); return; }
  RET(DISPLAY);
}
void imp_eglInitialize(void) {
  if (!check_display(ARG(0), 0)) return;
  if (emscripten_is_webgl_context_lost(webgl)) { egl_fail(EGL_NOT_INITIALIZED); return; }
  pthread_mutex_lock(&egl_lock);
  initialized = 1;
  pthread_mutex_unlock(&egl_lock);
  if (ARG(1)) W32(ARG(1), 1);
  if (ARG(2)) W32(ARG(2), 4);
  RET(EGL_TRUE);
}
void imp_eglGetError(void) { RET(last_error); last_error = EGL_SUCCESS; }
void imp_eglQueryString(void) {
  if (!check_display(ARG(0), 1)) return;
  const char *text;
  switch (ARG(1)) {
    case EGL_VENDOR: text = "ANDWASM WebGL"; break;
    case EGL_VERSION: text = "1.4 ANDWASM"; break;
    case EGL_CLIENT_APIS: text = "OpenGL_ES"; break;
    case EGL_EXTENSIONS: text = "EGL_KHR_create_context"; break;
    default: egl_fail(EGL_BAD_PARAMETER); return;
  }
  RET((uintptr_t)text);
}
void imp_eglBindAPI(void) {
  if (ARG(0) != EGL_OPENGL_ES_API) { egl_fail(EGL_BAD_PARAMETER); return; }
  RET(EGL_TRUE);
}
void imp_eglQueryAPI(void) { RET(EGL_OPENGL_ES_API); }

static int config_attrib(EGLint attr, EGLint *value) {
  switch (attr) {
    case EGL_RED_SIZE: *value = red; break;
    case EGL_GREEN_SIZE: *value = green; break;
    case EGL_BLUE_SIZE: *value = blue; break;
    case EGL_ALPHA_SIZE: *value = alpha; break;
    case EGL_BUFFER_SIZE: *value = red + green + blue + alpha; break;
    case EGL_DEPTH_SIZE: *value = depth; break;
    case EGL_STENCIL_SIZE: *value = stencil; break;
    case EGL_SAMPLES: *value = samples; break;
    case EGL_SAMPLE_BUFFERS: *value = sample_buffers; break;
    case EGL_CONFIG_ID: *value = 1; break;
    case EGL_CONFIG_CAVEAT: case EGL_TRANSPARENT_TYPE: case EGL_NATIVE_VISUAL_TYPE:
      *value = EGL_NONE; break;
    case EGL_COLOR_BUFFER_TYPE: *value = EGL_RGB_BUFFER; break;
    case EGL_NATIVE_VISUAL_ID: *value = visual; break;
    case EGL_NATIVE_RENDERABLE: case EGL_BIND_TO_TEXTURE_RGB: case EGL_BIND_TO_TEXTURE_RGBA:
      *value = EGL_FALSE; break;
    case EGL_RENDERABLE_TYPE: *value = EGL_OPENGL_ES2_BIT | EGL_OPENGL_ES3_BIT_KHR; break;
    case EGL_CONFORMANT: *value = 0; break; // WebGL is not identical to native GLES.
    case EGL_SURFACE_TYPE:
      *value = EGL_WINDOW_BIT | (pbuffer_limit ? EGL_PBUFFER_BIT : 0) |
               (webgl_attrs.preserveDrawingBuffer ? EGL_SWAP_BEHAVIOR_PRESERVED_BIT : 0); break;
    case EGL_MIN_SWAP_INTERVAL: case EGL_MAX_SWAP_INTERVAL: *value = 1; break;
    case EGL_LEVEL: case EGL_LUMINANCE_SIZE: case EGL_ALPHA_MASK_SIZE: *value = 0; break;
    case EGL_MAX_PBUFFER_WIDTH: case EGL_MAX_PBUFFER_HEIGHT: *value = pbuffer_limit; break;
    case EGL_MAX_PBUFFER_PIXELS:
      *value = pbuffer_limit > 46340 ? INT32_MAX : pbuffer_limit * pbuffer_limit; break;
    case EGL_TRANSPARENT_RED_VALUE: case EGL_TRANSPARENT_GREEN_VALUE: case EGL_TRANSPARENT_BLUE_VALUE:
      *value = EGL_DONT_CARE; break;
    default: return 0;
  }
  return 1;
}

static void return_configs(uint32_t configs, EGLint size, uint32_t count, int matches) {
  if (!count || (configs && size < 0)) { egl_fail(EGL_BAD_PARAMETER); return; }
  if (configs && matches && !size) matches = 0;
  if (configs && matches) W32(configs, CONFIG);
  W32(count, matches);
  RET(EGL_TRUE);
}
void imp_eglGetConfigs(void) {
  if (check_display(ARG(0), 1)) return_configs(ARG(1), ARG(2), ARG(3), 1);
}
void imp_eglGetConfigAttrib(void) {
  if (!check_display(ARG(0), 1)) return;
  if (ARG(1) != CONFIG) { egl_fail(EGL_BAD_CONFIG); return; }
  EGLint value;
  if (!ARG(3)) { egl_fail(EGL_BAD_PARAMETER); return; }
  if (!config_attrib(ARG(2), &value)) {
    if (getenv("GL_DEBUG")) fprintf(stderr, "[egl] unknown config attribute 0x%x\n", ARG(2));
    egl_fail(EGL_BAD_ATTRIBUTE);
    return;
  }
  W32(ARG(3), value);
  RET(EGL_TRUE);
}
void imp_eglChooseConfig(void) {
  if (!check_display(ARG(0), 1)) return;
  // The EGL defaults request ES 1.x unless the caller requests a different API.
  EGLint renderable = EGL_OPENGL_ES_BIT, surface_type = EGL_WINDOW_BIT, config_id = EGL_DONT_CARE;
  EGLint native_visual_type = EGL_DONT_CARE;
  int match = 1;
  for (uint32_t p = ARG(1); p && M32(p) != EGL_NONE; p += 8) {
    EGLint attr = M32(p), requested = M32(p + 4), actual;
    if (attr == EGL_MATCH_NATIVE_PIXMAP) {
      if (requested != EGL_NONE) { egl_fail(EGL_BAD_NATIVE_PIXMAP); return; }
      continue;
    }
    if (!config_attrib(attr, &actual) || attr == EGL_NATIVE_VISUAL_ID ||
        attr == EGL_MAX_PBUFFER_WIDTH || attr == EGL_MAX_PBUFFER_HEIGHT || attr == EGL_MAX_PBUFFER_PIXELS) {
      egl_fail(EGL_BAD_ATTRIBUTE); return;
    }
    if (getenv("GL_DEBUG")) fprintf(stderr, "[egl] config 0x%x: requested %d, available %d\n", attr, requested, actual);
    if (attr == EGL_CONFIG_ID) { config_id = requested; continue; }
    if (attr == EGL_RENDERABLE_TYPE) { renderable = requested; continue; }
    if (attr == EGL_SURFACE_TYPE) { surface_type = requested; continue; }
    if (attr == EGL_NATIVE_VISUAL_TYPE) { native_visual_type = requested; continue; }
    if (requested == EGL_DONT_CARE) {
      if (attr == EGL_LEVEL) { egl_fail(EGL_BAD_ATTRIBUTE); return; }
      continue;
    }
    switch (attr) {
      case EGL_RED_SIZE: case EGL_GREEN_SIZE: case EGL_BLUE_SIZE: case EGL_ALPHA_SIZE:
      case EGL_BUFFER_SIZE: case EGL_DEPTH_SIZE: case EGL_STENCIL_SIZE: case EGL_LUMINANCE_SIZE:
      case EGL_ALPHA_MASK_SIZE: case EGL_SAMPLES: case EGL_SAMPLE_BUFFERS:
        if (requested < 0) { egl_fail(EGL_BAD_ATTRIBUTE); return; }
        if (actual < requested && getenv("GL_DEBUG"))
          fprintf(stderr, "[egl] config attribute 0x%x: requires %d, has %d\n", attr, requested, actual);
        match &= actual >= requested; break;
      case EGL_CONFORMANT: match &= (actual & requested) == requested; break;
      case EGL_TRANSPARENT_RED_VALUE: case EGL_TRANSPARENT_GREEN_VALUE: case EGL_TRANSPARENT_BLUE_VALUE:
        break; // No transparent-color config.
      default: match &= actual == requested; break;
    }
  }
  EGLint actual_renderable, actual_surface;
  config_attrib(EGL_RENDERABLE_TYPE, &actual_renderable);
  config_attrib(EGL_SURFACE_TYPE, &actual_surface);
  match &= renderable == EGL_DONT_CARE || (actual_renderable & renderable) == renderable;
  match &= surface_type == EGL_DONT_CARE || (actual_surface & surface_type) == surface_type;
  if ((actual_surface & EGL_WINDOW_BIT) && native_visual_type != EGL_DONT_CARE)
    match &= native_visual_type == EGL_NONE;
  if (config_id != EGL_DONT_CARE) match = config_id == 1;
  if (getenv("GL_DEBUG")) fprintf(stderr, "[egl] ChooseConfig matches=%d renderable=0x%x/0x%x surface=0x%x/0x%x\n",
                                  match, renderable, actual_renderable, surface_type, actual_surface);
  return_configs(ARG(2), ARG(3), ARG(4), match);
}

void imp_eglCreateContext(void) {
  if (!check_display(ARG(0), 1)) return;
  if (ARG(1) != CONFIG) { egl_fail(EGL_BAD_CONFIG); return; }
  if (ARG(2)) {
    pthread_mutex_lock(&egl_lock);
    EGLint error = ARG(2) == context ? EGL_BAD_MATCH : EGL_BAD_CONTEXT;
    pthread_mutex_unlock(&egl_lock);
    egl_fail(error); return;
  }
  EGLint major = 1, minor = 0, flags = 0;
  for (uint32_t p = ARG(3); p && M32(p) != EGL_NONE; p += 8) {
    EGLint attr = M32(p), value = M32(p + 4);
    switch (attr) {
      case EGL_CONTEXT_MAJOR_VERSION_KHR: major = value; break;
      case EGL_CONTEXT_MINOR_VERSION_KHR: minor = value; break;
      case EGL_CONTEXT_FLAGS_KHR: flags = value; break;
      default: egl_fail(EGL_BAD_ATTRIBUTE); return;
    }
  }
  if ((major != 2 && major != 3) || minor != 0 || flags) {
    if (getenv("GL_DEBUG"))
      fprintf(stderr, "[egl] unsupported context request: GLES %d.%d flags 0x%x\n", major, minor, flags);
    egl_fail(EGL_BAD_MATCH); return;
  }
  pthread_mutex_lock(&egl_lock);
  if (!initialized) { pthread_mutex_unlock(&egl_lock); egl_fail(EGL_NOT_INITIALIZED); return; }
  // An unused guest handle can be discarded by EGL capability probes. Once bound,
  // this browser context cannot be reset to a fresh GL object namespace.
  if (context || context_used || has_owner) { pthread_mutex_unlock(&egl_lock); egl_fail(EGL_BAD_ALLOC); return; }
  context = next_handle++;
  RET(context);
  pthread_mutex_unlock(&egl_lock);
}
static void new_surface(EGLint width, EGLint height, EGLint largest) {
  pthread_mutex_lock(&egl_lock);
  if (!initialized || surface.handle) {
    EGLint error = initialized ? EGL_BAD_ALLOC : EGL_NOT_INITIALIZED;
    pthread_mutex_unlock(&egl_lock);
    egl_fail(error); return;
  }
  surface = (egl_surface_t){ next_handle++, width, height, largest };
  RET(surface.handle);
  pthread_mutex_unlock(&egl_lock);
}
void imp_eglCreateWindowSurface(void) {
  if (!check_display(ARG(0), 1)) return;
  if (ARG(1) != CONFIG) { egl_fail(EGL_BAD_CONFIG); return; }
  if (!valid_window(ARG(2))) { egl_fail(EGL_BAD_NATIVE_WINDOW); return; }
  for (uint32_t p = ARG(3); p && M32(p) != EGL_NONE; p += 8) {
    if (M32(p) != EGL_RENDER_BUFFER) { egl_fail(EGL_BAD_ATTRIBUTE); return; }
    if (M32(p + 4) != EGL_BACK_BUFFER) { egl_fail(EGL_BAD_MATCH); return; }
  }
  new_surface(0, 0, EGL_FALSE);
}
void imp_eglCreatePbufferSurface(void) {
  if (!check_display(ARG(0), 1)) return;
  if (ARG(1) != CONFIG) { egl_fail(EGL_BAD_CONFIG); return; }
  if (!pbuffer_limit) { egl_fail(EGL_BAD_MATCH); return; }
  EGLint width = 0, height = 0, largest = EGL_FALSE;
  for (uint32_t p = ARG(2); p && M32(p) != EGL_NONE; p += 8) {
    EGLint value = M32(p + 4);
    switch (M32(p)) {
      case EGL_WIDTH: width = value; break;
      case EGL_HEIGHT: height = value; break;
      case EGL_LARGEST_PBUFFER: largest = value; break;
      case EGL_TEXTURE_FORMAT: case EGL_TEXTURE_TARGET:
        if (value != EGL_NO_TEXTURE) { egl_fail(EGL_BAD_MATCH); return; }
        break;
      case EGL_MIPMAP_TEXTURE:
        if (value != EGL_FALSE) { egl_fail(EGL_BAD_MATCH); return; }
        break;
      default: egl_fail(EGL_BAD_ATTRIBUTE); return;
    }
  }
  if (width < 0 || height < 0 || (largest != EGL_FALSE && largest != EGL_TRUE)) {
    egl_fail(EGL_BAD_ATTRIBUTE); return;
  }
  if (!width || !height) { egl_fail(EGL_BAD_MATCH); return; } // No renderable zero-sized WebGL FBO.
  if (width > pbuffer_limit || height > pbuffer_limit) {
    if (!largest) { egl_fail(EGL_BAD_ALLOC); return; }
    if (width > pbuffer_limit) width = pbuffer_limit;
    if (height > pbuffer_limit) height = pbuffer_limit;
  }
  // Allocate on first bind, once the real context is current on the EGL caller.
  new_surface(width, height, largest);
}
void imp_eglDestroyContext(void) {
  if (!check_display(ARG(0), 1)) return;
  pthread_mutex_lock(&egl_lock);
  if (!context || ARG(1) != context) { pthread_mutex_unlock(&egl_lock); egl_fail(EGL_BAD_CONTEXT); return; }
  context = 0; // Existing binding remains current until unbound.
  pthread_mutex_unlock(&egl_lock);
  RET(EGL_TRUE);
}
void imp_eglDestroySurface(void) {
  if (!check_display(ARG(0), 1)) return;
  pthread_mutex_lock(&egl_lock);
  if (!surface.handle || ARG(1) != surface.handle) { pthread_mutex_unlock(&egl_lock); egl_fail(EGL_BAD_SURFACE); return; }
  surface = (egl_surface_t){ 0 };
  pthread_mutex_unlock(&egl_lock);
  RET(EGL_TRUE);
}
void imp_eglTerminate(void) {
  if (!check_display(ARG(0), 0)) return;
  pthread_mutex_lock(&egl_lock);
  initialized = 0;
  context = 0; // EGL objects cease to be valid; the host still owns WebGL.
  surface = (egl_surface_t){ 0 };
  pthread_mutex_unlock(&egl_lock);
  RET(EGL_TRUE);
}

static void delete_pbuffer(void) {
  if (!pbuffer.fbo) return;
  glDeleteFramebuffers(1, &pbuffer.fbo);
  glDeleteRenderbuffers(1, &pbuffer.color);
  if (pbuffer.depth) glDeleteRenderbuffers(1, &pbuffer.depth);
  pbuffer.handle = pbuffer.fbo = pbuffer.color = pbuffer.depth = 0;
}

static int make_pbuffer(egl_surface_t target) {
  if (target.handle == pbuffer.handle) return 1;
  GLint draw, read, previous_rb;
  glGetIntegerv(GL_DRAW_FRAMEBUFFER_BINDING, &draw);
  glGetIntegerv(GL_READ_FRAMEBUFFER_BINDING, &read);
  glGetIntegerv(GL_RENDERBUFFER_BINDING, &previous_rb);
  GLuint fbo = 0, color = 0, depth_rb = 0;
  glGenFramebuffers(1, &fbo);
  glBindFramebuffer(GL_FRAMEBUFFER, fbo);
  glGenRenderbuffers(1, &color);
  glBindRenderbuffer(GL_RENDERBUFFER, color);
  glRenderbufferStorage(GL_RENDERBUFFER, pbuffer_color, target.width, target.height);
  glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, color);
  if (pbuffer_depth) {
    glGenRenderbuffers(1, &depth_rb);
    glBindRenderbuffer(GL_RENDERBUFFER, depth_rb);
    glRenderbufferStorage(GL_RENDERBUFFER, pbuffer_depth, target.width, target.height);
    GLenum attachment = !stencil ? GL_DEPTH_ATTACHMENT :
                        !depth ? GL_STENCIL_ATTACHMENT : GL_DEPTH_STENCIL_ATTACHMENT;
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, attachment, GL_RENDERBUFFER, depth_rb);
  }
  glBindRenderbuffer(GL_RENDERBUFFER, previous_rb);
  if (!fbo || !color || (pbuffer_depth && !depth_rb) ||
      glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) {
    glBindFramebuffer(GL_DRAW_FRAMEBUFFER, draw);
    glBindFramebuffer(GL_READ_FRAMEBUFFER, read);
    glDeleteFramebuffers(1, &fbo);
    glDeleteRenderbuffers(1, &color);
    if (depth_rb) glDeleteRenderbuffers(1, &depth_rb);
    return 0;
  }
  delete_pbuffer();
  pbuffer.handle = target.handle;
  pbuffer.fbo = fbo;
  pbuffer.color = color;
  pbuffer.depth = depth_rb;
  return 1;
}

static int unbind_context(void) {
  if (!bound_context) return 1;
  pthread_mutex_lock(&egl_lock);
  int discard = pbuffer.handle && pbuffer.handle != surface.handle;
  pthread_mutex_unlock(&egl_lock);
  if (discard) { glBindFramebuffer(GL_FRAMEBUFFER, 0); delete_pbuffer(); }
  if (emscripten_webgl_make_context_current(0) != EMSCRIPTEN_RESULT_SUCCESS) return 0;
  pthread_mutex_lock(&egl_lock);
  has_owner = 0;
  pthread_mutex_unlock(&egl_lock);
  bound_context = bound_pbuffer = 0;
  bound_surface = (egl_surface_t){ 0 };
  return 1;
}
void imp_eglMakeCurrent(void) {
  uint32_t draw = ARG(1), read = ARG(2), ctx = ARG(3);
  if (!check_display(ARG(0), draw || read || ctx)) return;
  if (!draw && !read && !ctx) {
    if (!unbind_context()) { egl_fail(EGL_BAD_ACCESS); return; }
    RET(EGL_TRUE); return;
  }
  if (!draw || !read || !ctx || draw != read) { egl_fail(EGL_BAD_MATCH); return; }
  pthread_mutex_lock(&egl_lock);
  egl_surface_t target = surface;
  EGLint error = !initialized ? EGL_NOT_INITIALIZED : ctx != context ? EGL_BAD_CONTEXT :
                   draw != target.handle ? EGL_BAD_SURFACE :
                   has_owner && !pthread_equal(owner, pthread_self()) ? EGL_BAD_ACCESS : EGL_SUCCESS;
  if (error != EGL_SUCCESS) { pthread_mutex_unlock(&egl_lock); egl_fail(error); return; }
  int already_owned = has_owner;
  has_owner = 1;
  owner = pthread_self();
  pthread_mutex_unlock(&egl_lock);
  // Do not hold egl_lock across a synchronous proxy to the browser thread.
  EMSCRIPTEN_WEBGL_CONTEXT_HANDLE previous = emscripten_webgl_get_current_context();
  if (emscripten_is_webgl_context_lost(webgl)) error = EGL_CONTEXT_LOST;
  else if (emscripten_webgl_make_context_current(webgl) != EMSCRIPTEN_RESULT_SUCCESS) error = EGL_BAD_ACCESS;
  else if (target.width && !make_pbuffer(target)) {
    emscripten_webgl_make_context_current(previous);
    error = EGL_BAD_ALLOC;
  }
  if (error != EGL_SUCCESS) {
    if (!already_owned) {
      pthread_mutex_lock(&egl_lock);
      has_owner = 0;
      pthread_mutex_unlock(&egl_lock);
    }
    egl_fail(error); return;
  }
  if (target.handle != bound_surface.handle) {
    glBindFramebuffer(GL_FRAMEBUFFER, target.width ? pbuffer.fbo : 0);
    if (!target.width) delete_pbuffer();
  }
  pthread_mutex_lock(&egl_lock);
  context_used = 1;
  pthread_mutex_unlock(&egl_lock);
  bound_context = ctx;
  bound_surface = target;
  bound_pbuffer = target.width ? pbuffer.fbo : 0;
  RET(EGL_TRUE);
}
void imp_eglGetCurrentContext(void) { RET(bound_context); }
void imp_eglGetCurrentDisplay(void) { RET(bound_context ? DISPLAY : 0); }
void imp_eglGetCurrentSurface(void) {
  if (ARG(0) != EGL_DRAW && ARG(0) != EGL_READ) { egl_fail(EGL_BAD_PARAMETER); return; }
  RET(bound_surface.handle);
}
void imp_eglReleaseThread(void) {
  if (!unbind_context()) { egl_fail(EGL_BAD_ACCESS); return; }
  last_error = EGL_SUCCESS;
  RET(EGL_TRUE);
}

static egl_surface_t find_surface(uint32_t display, uint32_t candidate) {
  egl_surface_t target = { 0 };
  if (!check_display(display, 1)) return target;
  if (candidate) {
    pthread_mutex_lock(&egl_lock);
    if (candidate == surface.handle) target = surface;
    else if (candidate == bound_surface.handle) target = bound_surface;
    pthread_mutex_unlock(&egl_lock);
  }
  if (!target.handle) egl_fail(EGL_BAD_SURFACE);
  return target;
}
static EGLint swap_behavior(egl_surface_t target) {
  return target.width || webgl_attrs.preserveDrawingBuffer ? EGL_BUFFER_PRESERVED : EGL_BUFFER_DESTROYED;
}
void imp_eglQueryContext(void) {
  if (!check_display(ARG(0), 1)) return;
  pthread_mutex_lock(&egl_lock);
  int valid = ARG(1) && ARG(1) == context;
  pthread_mutex_unlock(&egl_lock);
  if (!valid) { egl_fail(EGL_BAD_CONTEXT); return; }
  if (!ARG(3)) { egl_fail(EGL_BAD_PARAMETER); return; }
  EGLint value;
  switch (ARG(2)) {
    case EGL_CONFIG_ID: value = 1; break;
    case EGL_CONTEXT_CLIENT_TYPE: value = EGL_OPENGL_ES_API; break;
    case EGL_CONTEXT_CLIENT_VERSION: value = 3; break; // WebGL2's actual GLES-equivalent major.
    case EGL_RENDER_BUFFER: value = bound_context == ARG(1) ? EGL_BACK_BUFFER : EGL_NONE; break;
    default: egl_fail(EGL_BAD_ATTRIBUTE); return;
  }
  W32(ARG(3), value);
  RET(EGL_TRUE);
}
void imp_eglQuerySurface(void) {
  egl_surface_t target = find_surface(ARG(0), ARG(1));
  if (!target.handle) return;
  if (!ARG(3)) { egl_fail(EGL_BAD_PARAMETER); return; }
  EGLint value;
  switch (ARG(2)) {
    case EGL_WIDTH: case EGL_HEIGHT: {
      int width = target.width, height = target.height;
      if (!width && emscripten_webgl_get_drawing_buffer_size(webgl, &width, &height) != EMSCRIPTEN_RESULT_SUCCESS) {
        egl_fail(EGL_BAD_SURFACE); return;
      }
      value = ARG(2) == EGL_WIDTH ? width : height;
      break;
    }
    case EGL_CONFIG_ID: value = 1; break;
    case EGL_RENDER_BUFFER: value = EGL_BACK_BUFFER; break;
    case EGL_SWAP_BEHAVIOR: value = swap_behavior(target); break;
    case EGL_MULTISAMPLE_RESOLVE: value = EGL_MULTISAMPLE_RESOLVE_DEFAULT; break;
    case EGL_HORIZONTAL_RESOLUTION: case EGL_VERTICAL_RESOLUTION: case EGL_PIXEL_ASPECT_RATIO:
      value = EGL_UNKNOWN; break;
    case EGL_LARGEST_PBUFFER: value = target.largest; break;
    case EGL_MIPMAP_TEXTURE: value = EGL_FALSE; break;
    case EGL_TEXTURE_FORMAT: case EGL_TEXTURE_TARGET: value = EGL_NO_TEXTURE; break;
    case EGL_MIPMAP_LEVEL: value = 0; break;
    default: egl_fail(EGL_BAD_ATTRIBUTE); return;
  }
  W32(ARG(3), value);
  RET(EGL_TRUE);
}
void imp_eglSurfaceAttrib(void) {
  egl_surface_t target = find_surface(ARG(0), ARG(1));
  if (!target.handle) return;
  switch (ARG(2)) {
    case EGL_SWAP_BEHAVIOR:
      if (ARG(3) != EGL_BUFFER_PRESERVED && ARG(3) != EGL_BUFFER_DESTROYED) { egl_fail(EGL_BAD_ATTRIBUTE); return; }
      if (ARG(3) != (uint32_t)swap_behavior(target)) { egl_fail(EGL_BAD_MATCH); return; }
      break;
    case EGL_MULTISAMPLE_RESOLVE:
      if (ARG(3) != EGL_MULTISAMPLE_RESOLVE_DEFAULT) { egl_fail(EGL_BAD_MATCH); return; }
      break;
    default: egl_fail(EGL_BAD_ATTRIBUTE); return;
  }
  RET(EGL_TRUE);
}
void imp_eglSwapInterval(void) {
  if (!check_display(ARG(0), 1)) return;
  if (!bound_surface.handle) { egl_fail(EGL_BAD_SURFACE); return; }
  // EGL clamps to the config's min/max (both 1): the browser selects the presentation cadence.
  RET(EGL_TRUE);
}
void imp_eglSwapBuffers(void) {
  egl_surface_t target = find_surface(ARG(0), ARG(1));
  if (!target.handle) return;
  if (!bound_context || target.handle != bound_surface.handle) { egl_fail(EGL_BAD_SURFACE); return; }
  if (emscripten_is_webgl_context_lost(webgl)) { egl_fail(EGL_CONTEXT_LOST); return; }
  if (target.width) {
    // Pbuffers have no native window to post to.
    glFlush();
  } else if (webgl_attrs.explicitSwapControl || host_backbuffer) {
    if (emscripten_webgl_commit_frame() != EMSCRIPTEN_RESULT_SUCCESS) { egl_fail(EGL_BAD_SURFACE); return; }
  } else {
    // Implicit-swap WebGL presents on return to the browser event loop.
    glFlush();
  }
  static atomic_bool presented;
  if (!target.width && !atomic_exchange(&presented, 1))
    fprintf(stderr, "[egl] first frame presented\n");
  RET(EGL_TRUE);
}

// The guest calls ARM thunks, not wasm function pointers. Keep one ordered table for wrapper
// definitions and lookup. The existing GLES2 import wrappers already decode AAPCS arguments.
#define I(n) ARG(n)
#define P_(n) ARGP(n)
#define F(n) argf_w(n)
#define GLES_PROCS(EXIST, VOID, RESULT, ALIAS) \
  EXIST(glActiveTexture) \
  EXIST(glAttachShader) \
  VOID(glBeginQuery, (I(0), I(1))) \
  VOID(glBeginTransformFeedback, (I(0))) \
  EXIST(glBindAttribLocation) \
  EXIST(glBindBuffer) \
  VOID(glBindBufferBase, (I(0), I(1), I(2))) \
  VOID(glBindBufferRange, (I(0), I(1), I(2), (int32_t)I(3), (int32_t)I(4))) \
  ALIAS(glBindFramebuffer, unity_imp_glBindFramebuffer) \
  EXIST(glBindRenderbuffer) \
  VOID(glBindSampler, (I(0), I(1))) \
  EXIST(glBindTexture) \
  VOID(glBindTransformFeedback, (I(0), I(1))) \
  VOID(glBindVertexArray, (I(0))) \
  ALIAS(glBindVertexArrayOES, imp_glBindVertexArray) \
  VOID(glBlendColor, (F(0), F(1), F(2), F(3))) \
  EXIST(glBlendEquation) \
  VOID(glBlendEquationSeparate, (I(0), I(1))) \
  EXIST(glBlendFunc) \
  VOID(glBlendFuncSeparate, (I(0), I(1), I(2), I(3))) \
  VOID(glBlitFramebuffer, (I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7), I(8), I(9))) \
  ALIAS(glBlitFramebufferNV, imp_glBlitFramebuffer) \
  ALIAS(glBufferData, unity_imp_glBufferData) \
  EXIST(glBufferSubData) \
  EXIST(glCheckFramebufferStatus) \
  EXIST(glClear) \
  VOID(glClearBufferfi, (I(0), I(1), F(2), I(3))) \
  VOID(glClearBufferfv, (I(0), I(1), P_(2))) \
  VOID(glClearBufferiv, (I(0), I(1), P_(2))) \
  VOID(glClearBufferuiv, (I(0), I(1), P_(2))) \
  EXIST(glClearColor) \
  EXIST(glClearDepthf) \
  EXIST(glClearStencil) \
  RESULT(glClientWaitSync, (P_(0), I(1), argl_w(2))) \
  EXIST(glColorMask) \
  EXIST(glCompileShader) \
  EXIST(glCompressedTexImage2D) \
  VOID(glCompressedTexImage3D, (I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7), P_(8))) \
  VOID(glCompressedTexSubImage2D, (I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7), P_(8))) \
  VOID(glCompressedTexSubImage3D, (I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7), I(8), I(9), P_(10))) \
  VOID(glCopyBufferSubData, (I(0), I(1), (int32_t)I(2), (int32_t)I(3), (int32_t)I(4))) \
  VOID(glCopyTexImage2D, (I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7))) \
  VOID(glCopyTexSubImage2D, (I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7))) \
  VOID(glCopyTexSubImage3D, (I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7), I(8))) \
  ALIAS(glCopyTexSubImage3DOES, imp_glCopyTexSubImage3D) \
  EXIST(glCreateProgram) \
  EXIST(glCreateShader) \
  EXIST(glCullFace) \
  EXIST(glDeleteBuffers) \
  EXIST(glDeleteFramebuffers) \
  EXIST(glDeleteProgram) \
  VOID(glDeleteQueries, (I(0), P_(1))) \
  EXIST(glDeleteRenderbuffers) \
  VOID(glDeleteSamplers, (I(0), P_(1))) \
  EXIST(glDeleteShader) \
  VOID(glDeleteSync, (P_(0))) \
  EXIST(glDeleteTextures) \
  VOID(glDeleteTransformFeedbacks, (I(0), P_(1))) \
  VOID(glDeleteVertexArrays, (I(0), P_(1))) \
  ALIAS(glDeleteVertexArraysOES, imp_glDeleteVertexArrays) \
  EXIST(glDepthFunc) \
  EXIST(glDepthMask) \
  VOID(glDepthRangef, (F(0), F(1))) \
  VOID(glDetachShader, (I(0), I(1))) \
  EXIST(glDisable) \
  EXIST(glDisableVertexAttribArray) \
  EXIST(glDrawArrays) \
  VOID(glDrawArraysInstanced, (I(0), I(1), I(2), I(3))) \
  ALIAS(glDrawArraysInstancedANGLE, imp_glDrawArraysInstanced) \
  ALIAS(glDrawArraysInstancedEXT, imp_glDrawArraysInstanced) \
  ALIAS(glDrawArraysInstancedNV, imp_glDrawArraysInstanced) \
  ALIAS(glDrawBuffers, imp_glDrawBuffers) \
  ALIAS(glDrawBuffersEXT, imp_glDrawBuffers) \
  ALIAS(glDrawBuffersNV, imp_glDrawBuffers) \
  EXIST(glDrawElements) \
  VOID(glDrawElementsInstanced, (I(0), I(1), I(2), P_(3), I(4))) \
  ALIAS(glDrawElementsInstancedANGLE, imp_glDrawElementsInstanced) \
  ALIAS(glDrawElementsInstancedEXT, imp_glDrawElementsInstanced) \
  ALIAS(glDrawElementsInstancedNV, imp_glDrawElementsInstanced) \
  VOID(glDrawRangeElements, (I(0), I(1), I(2), I(3), I(4), P_(5))) \
  EXIST(glEnable) \
  EXIST(glEnableVertexAttribArray) \
  VOID(glEndQuery, (I(0))) \
  VOID(glEndTransformFeedback, ()) \
  RESULT(glFenceSync, (I(0), I(1))) \
  VOID(glFinish, ()) \
  VOID(glFlush, ()) \
  EXIST(glFlushMappedBufferRange) \
  EXIST(glFramebufferRenderbuffer) \
  EXIST(glFramebufferTexture2D) \
  VOID(glFramebufferTextureLayer, (I(0), I(1), I(2), I(3), I(4))) \
  EXIST(glFrontFace) \
  EXIST(glGenBuffers) \
  EXIST(glGenFramebuffers) \
  VOID(glGenQueries, (I(0), P_(1))) \
  EXIST(glGenRenderbuffers) \
  VOID(glGenSamplers, (I(0), P_(1))) \
  EXIST(glGenTextures) \
  VOID(glGenTransformFeedbacks, (I(0), P_(1))) \
  VOID(glGenVertexArrays, (I(0), P_(1))) \
  ALIAS(glGenVertexArraysOES, imp_glGenVertexArrays) \
  EXIST(glGenerateMipmap) \
  EXIST(glGetActiveAttrib) \
  EXIST(glGetActiveUniform) \
  VOID(glGetActiveUniformBlockName, (I(0), I(1), I(2), P_(3), P_(4))) \
  VOID(glGetActiveUniformBlockiv, (I(0), I(1), I(2), P_(3))) \
  VOID(glGetActiveUniformsiv, (I(0), I(1), P_(2), I(3), P_(4))) \
  VOID(glGetAttachedShaders, (I(0), I(1), P_(2), P_(3))) \
  EXIST(glGetAttribLocation) \
  EXIST(glGetBooleanv) \
  VOID(glGetBufferParameteri64v, (I(0), I(1), P_(2))) \
  VOID(glGetBufferParameteriv, (I(0), I(1), P_(2))) \
  VOID(glGetBufferPointerv, (I(0), I(1), P_(2))) \
  EXIST(glGetError) \
  EXIST(glGetFloatv) \
  RESULT(glGetFragDataLocation, (I(0), P_(1))) \
  ALIAS(glGetFramebufferAttachmentParameteriv, imp_glGetFramebufferAttachmentParameteriv) \
  VOID(glGetInteger64i_v, (I(0), I(1), P_(2))) \
  VOID(glGetInteger64v, (I(0), P_(1))) \
  VOID(glGetIntegeri_v, (I(0), I(1), P_(2))) \
  ALIAS(glGetIntegerv, unity_imp_glGetIntegerv) \
  VOID(glGetInternalformativ, (I(0), I(1), I(2), I(3), P_(4))) \
  VOID(glGetProgramBinary, (I(0), I(1), P_(2), P_(3), P_(4))) \
  EXIST(glGetProgramInfoLog) \
  EXIST(glGetProgramiv) \
  VOID(glGetQueryObjectuiv, (I(0), I(1), P_(2))) \
  VOID(glGetQueryiv, (I(0), I(1), P_(2))) \
  VOID(glGetRenderbufferParameteriv, (I(0), I(1), P_(2))) \
  VOID(glGetSamplerParameterfv, (I(0), I(1), P_(2))) \
  VOID(glGetSamplerParameteriv, (I(0), I(1), P_(2))) \
  EXIST(glGetShaderInfoLog) \
  VOID(glGetShaderPrecisionFormat, (I(0), I(1), P_(2), P_(3))) \
  EXIST(glGetShaderSource) \
  EXIST(glGetShaderiv) \
  EXIST(glGetString) \
  RESULT(glGetStringi, (I(0), I(1))) \
  VOID(glGetSynciv, (P_(0), I(1), I(2), P_(3), P_(4))) \
  VOID(glGetTexParameterfv, (I(0), I(1), P_(2))) \
  VOID(glGetTexParameteriv, (I(0), I(1), P_(2))) \
  VOID(glGetTransformFeedbackVarying, (I(0), I(1), I(2), P_(3), P_(4), P_(5), P_(6))) \
  RESULT(glGetUniformBlockIndex, (I(0), P_(1))) \
  VOID(glGetUniformIndices, (I(0), I(1), P_(2), P_(3))) \
  EXIST(glGetUniformLocation) \
  VOID(glGetUniformfv, (I(0), I(1), P_(2))) \
  VOID(glGetUniformiv, (I(0), I(1), P_(2))) \
  VOID(glGetUniformuiv, (I(0), I(1), P_(2))) \
  VOID(glGetVertexAttribIiv, (I(0), I(1), P_(2))) \
  VOID(glGetVertexAttribIuiv, (I(0), I(1), P_(2))) \
  VOID(glGetVertexAttribPointerv, (I(0), I(1), P_(2))) \
  VOID(glGetVertexAttribfv, (I(0), I(1), P_(2))) \
  VOID(glGetVertexAttribiv, (I(0), I(1), P_(2))) \
  VOID(glHint, (I(0), I(1))) \
  ALIAS(glInvalidateFramebuffer, imp_glInvalidateFramebuffer) \
  ALIAS(glInvalidateSubFramebuffer, imp_glInvalidateSubFramebuffer) \
  EXIST(glIsBuffer) \
  EXIST(glIsEnabled) \
  RESULT(glIsFramebuffer, (I(0))) \
  RESULT(glIsProgram, (I(0))) \
  RESULT(glIsQuery, (I(0))) \
  EXIST(glIsRenderbuffer) \
  RESULT(glIsSampler, (I(0))) \
  RESULT(glIsShader, (I(0))) \
  RESULT(glIsSync, (P_(0))) \
  RESULT(glIsTexture, (I(0))) \
  RESULT(glIsTransformFeedback, (I(0))) \
  RESULT(glIsVertexArray, (I(0))) \
  ALIAS(glIsVertexArrayOES, imp_glIsVertexArray) \
  EXIST(glLineWidth) \
  EXIST(glLinkProgram) \
  EXIST(glMapBufferRange) \
  VOID(glPauseTransformFeedback, ()) \
  EXIST(glPixelStorei) \
  VOID(glPolygonOffset, (F(0), F(1))) \
  VOID(glProgramBinary, (I(0), I(1), P_(2), I(3))) \
  VOID(glProgramParameteri, (I(0), I(1), I(2))) \
  ALIAS(glReadBuffer, imp_glReadBuffer) \
  EXIST(glReadPixels) \
  VOID(glReleaseShaderCompiler, ()) \
  EXIST(glRenderbufferStorage) \
  VOID(glRenderbufferStorageMultisample, (I(0), I(1), I(2), I(3), I(4))) \
  ALIAS(glRenderbufferStorageMultisampleANGLE, imp_glRenderbufferStorageMultisample) \
  ALIAS(glRenderbufferStorageMultisampleNV, imp_glRenderbufferStorageMultisample) \
  VOID(glResumeTransformFeedback, ()) \
  VOID(glSampleCoverage, (F(0), I(1))) \
  VOID(glSamplerParameterf, (I(0), I(1), F(2))) \
  VOID(glSamplerParameterfv, (I(0), I(1), P_(2))) \
  VOID(glSamplerParameteri, (I(0), I(1), I(2))) \
  VOID(glSamplerParameteriv, (I(0), I(1), P_(2))) \
  EXIST(glScissor) \
  VOID(glShaderBinary, (I(0), P_(1), I(2), P_(3), I(4))) \
  EXIST(glShaderSource) \
  EXIST(glStencilFunc) \
  VOID(glStencilFuncSeparate, (I(0), I(1), I(2), I(3))) \
  EXIST(glStencilMask) \
  VOID(glStencilMaskSeparate, (I(0), I(1))) \
  EXIST(glStencilOp) \
  VOID(glStencilOpSeparate, (I(0), I(1), I(2), I(3))) \
  ALIAS(glTexImage2D, unity_imp_glTexImage2D) \
  VOID(glTexImage3D, (I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7), I(8), P_(9))) \
  ALIAS(glTexImage3DOES, imp_glTexImage3D) \
  VOID(glTexParameterf, (I(0), I(1), F(2))) \
  VOID(glTexParameterfv, (I(0), I(1), P_(2))) \
  EXIST(glTexParameteri) \
  VOID(glTexParameteriv, (I(0), I(1), P_(2))) \
  VOID(glTexStorage2D, (I(0), I(1), I(2), I(3), I(4))) \
  ALIAS(glTexStorage2DEXT, imp_glTexStorage2D) \
  VOID(glTexStorage3D, (I(0), I(1), I(2), I(3), I(4), I(5))) \
  ALIAS(glTexStorage3DEXT, imp_glTexStorage3D) \
  EXIST(glTexSubImage2D) \
  VOID(glTexSubImage3D, (I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7), I(8), I(9), P_(10))) \
  ALIAS(glTexSubImage3DOES, imp_glTexSubImage3D) \
  VOID(glTransformFeedbackVaryings, (I(0), I(1), P_(2), I(3))) \
  EXIST(glUniform1f) \
  EXIST(glUniform1fv) \
  EXIST(glUniform1i) \
  VOID(glUniform1iv, (I(0), I(1), P_(2))) \
  VOID(glUniform1ui, (I(0), I(1))) \
  VOID(glUniform1uiv, (I(0), I(1), P_(2))) \
  EXIST(glUniform2f) \
  EXIST(glUniform2fv) \
  EXIST(glUniform2i) \
  EXIST(glUniform2iv) \
  VOID(glUniform2ui, (I(0), I(1), I(2))) \
  VOID(glUniform2uiv, (I(0), I(1), P_(2))) \
  EXIST(glUniform3f) \
  EXIST(glUniform3fv) \
  EXIST(glUniform3i) \
  EXIST(glUniform3iv) \
  VOID(glUniform3ui, (I(0), I(1), I(2), I(3))) \
  VOID(glUniform3uiv, (I(0), I(1), P_(2))) \
  EXIST(glUniform4f) \
  EXIST(glUniform4fv) \
  EXIST(glUniform4i) \
  EXIST(glUniform4iv) \
  VOID(glUniform4ui, (I(0), I(1), I(2), I(3), I(4))) \
  VOID(glUniform4uiv, (I(0), I(1), P_(2))) \
  VOID(glUniformBlockBinding, (I(0), I(1), I(2))) \
  EXIST(glUniformMatrix2fv) \
  VOID(glUniformMatrix2x3fv, (I(0), I(1), I(2), P_(3))) \
  VOID(glUniformMatrix2x4fv, (I(0), I(1), I(2), P_(3))) \
  EXIST(glUniformMatrix3fv) \
  VOID(glUniformMatrix3x2fv, (I(0), I(1), I(2), P_(3))) \
  VOID(glUniformMatrix3x4fv, (I(0), I(1), I(2), P_(3))) \
  EXIST(glUniformMatrix4fv) \
  VOID(glUniformMatrix4x2fv, (I(0), I(1), I(2), P_(3))) \
  VOID(glUniformMatrix4x3fv, (I(0), I(1), I(2), P_(3))) \
  EXIST(glUnmapBuffer) \
  EXIST(glUseProgram) \
  VOID(glValidateProgram, (I(0))) \
  VOID(glVertexAttrib1f, (I(0), F(1))) \
  VOID(glVertexAttrib1fv, (I(0), P_(1))) \
  VOID(glVertexAttrib2f, (I(0), F(1), F(2))) \
  VOID(glVertexAttrib2fv, (I(0), P_(1))) \
  VOID(glVertexAttrib3f, (I(0), F(1), F(2), F(3))) \
  VOID(glVertexAttrib3fv, (I(0), P_(1))) \
  VOID(glVertexAttrib4f, (I(0), F(1), F(2), F(3), F(4))) \
  VOID(glVertexAttrib4fv, (I(0), P_(1))) \
  VOID(glVertexAttribDivisor, (I(0), I(1))) \
  ALIAS(glVertexAttribDivisorANGLE, imp_glVertexAttribDivisor) \
  ALIAS(glVertexAttribDivisorEXT, imp_glVertexAttribDivisor) \
  ALIAS(glVertexAttribDivisorNV, imp_glVertexAttribDivisor) \
  VOID(glVertexAttribI4i, (I(0), I(1), I(2), I(3), I(4))) \
  VOID(glVertexAttribI4iv, (I(0), P_(1))) \
  VOID(glVertexAttribI4ui, (I(0), I(1), I(2), I(3), I(4))) \
  VOID(glVertexAttribI4uiv, (I(0), P_(1))) \
  VOID(glVertexAttribIPointer, (I(0), I(1), I(2), I(3), P_(4))) \
  EXIST(glVertexAttribPointer) \
  EXIST(glViewport) \
  VOID(glWaitSync, (P_(0), I(1), argl_w(2)))

// WebGL has no mapped pointers. Stage data in shared Wasm memory, then transfer
// the requested write ranges on the browser thread that owns the context.
EM_JS(int, mapped_buffer, (int op, GLenum target, GLintptr offset, GLsizeiptr length, GLbitfield access), {
  let binding;
  switch (target) {
    case 0x8892: binding = 0x8894; break;
    case 0x8893: binding = 0x8895; break;
    case 0x8f36: case 0x8f37: binding = target; break;
    case 0x88eb: binding = 0x88ed; break;
    case 0x88ec: binding = 0x88ef; break;
    case 0x8a11: binding = 0x8a28; break;
    case 0x8c8e: binding = 0x8c8f; break;
    default: GL.recordError(0x500); return 0;
  }
  const buffer = GLctx.getParameter(binding);
  if (!buffer) { GL.recordError(0x502); return 0; }
  const maps = GL.currentContext.unityMappedBuffers ||
      (GL.currentContext.unityMappedBuffers = new WeakMap());
  const map = maps.get(buffer);
  if (op === 0) {
    if (offset < 0 || length <= 0 || offset + length > GLctx.getBufferParameter(target, 0x8764) ||
        (access & ~63) || !(access & 3)) { GL.recordError(0x501); return 0; }
    if (map || ((access & 1) && (access & 44)) || ((access & 16) && !(access & 2))) {
      GL.recordError(0x502);
      return 0;
    }
    const mem = _malloc(length);
    if (!mem) { GL.recordError(0x505); return 0; }
    if (!(access & 12)) GLctx.getBufferSubData(target, offset, GROWABLE_HEAP_U8(), mem, length);
    maps.set(buffer, { mem, offset, length, access });
    return mem;
  }
  if (!map || (op === 1 && !(map.access & 16))) { GL.recordError(0x502); return 0; }
  if (op === 1) {
    if (offset < 0 || length < 0 || offset + length > map.length) { GL.recordError(0x501); return 0; }
    if (length) GLctx.bufferSubData(target, map.offset + offset, GROWABLE_HEAP_U8(), map.mem + offset, length);
    return 0;
  }
  if ((map.access & 18) === 2) GLctx.bufferSubData(target, map.offset, GROWABLE_HEAP_U8(), map.mem, map.length);
  maps.delete(buffer);
  _free(map.mem);
  return 1;
});

static uint32_t buffer_op(int op, uint32_t target, int32_t offset, int32_t length, uint32_t access) {
  if (emscripten_is_main_runtime_thread()) return mapped_buffer(op, target, offset, length, access);
  return emscripten_sync_run_in_main_runtime_thread(
      EM_FUNC_SIG_IIIIII, mapped_buffer, op, target, offset, length, access);
}
void imp_glMapBufferRange(void) { RET(buffer_op(0, I(0), I(1), I(2), I(3))); }
void imp_glFlushMappedBufferRange(void) { buffer_op(1, I(0), I(1), I(2), 0); }
void imp_glUnmapBuffer(void) { RET(buffer_op(2, I(0), 0, 0, 0)); }

// Do not reuse Cocos's GLES2 texture format rewriting or map-buffer shadow bookkeeping.
void unity_imp_glBufferData(void) { glBufferData(I(0), (int32_t)I(1), P_(2), I(3)); }
void unity_imp_glTexImage2D(void) { glTexImage2D(I(0), I(1), I(2), I(3), I(4), I(5), I(6), I(7), P_(8)); }

// An EGL default framebuffer can be backed by a WebGL FBO (an Emscripten presentation
// backbuffer, or our pbuffer). Translate default-buffer names at that boundary only.
void unity_imp_glBindFramebuffer(void) {
  GLuint fbo = I(1);
  glBindFramebuffer(I(0), fbo ? fbo : bound_pbuffer);
}
void unity_imp_glGetIntegerv(void) {
  GLenum pname = I(0);
  GLint *value = P_(1);
  glGetIntegerv(pname, value);
  if (bound_pbuffer && value && (pname == GL_DRAW_FRAMEBUFFER_BINDING || pname == GL_READ_FRAMEBUFFER_BINDING) &&
      (GLuint)*value == bound_pbuffer) *value = 0;
}
static int fbo_backed_default(GLenum target) {
  if (!bound_pbuffer && !host_backbuffer) return 0;
  GLint fbo = -1;
  glGetIntegerv(target == GL_READ_FRAMEBUFFER ? GL_READ_FRAMEBUFFER_BINDING : GL_DRAW_FRAMEBUFFER_BINDING, &fbo);
  return (GLuint)fbo == bound_pbuffer;
}
static GLenum fbo_attachment(GLenum name) {
  switch (name) {
    case GL_COLOR: case GL_BACK: return GL_COLOR_ATTACHMENT0;
    case GL_DEPTH: return GL_DEPTH_ATTACHMENT;
    case GL_STENCIL: return GL_STENCIL_ATTACHMENT;
    default: return name;
  }
}
void imp_glGetFramebufferAttachmentParameteriv(void) {
  GLenum target = I(0), attachment = I(1);
  if (fbo_attachment(attachment) != attachment && fbo_backed_default(target))
    attachment = fbo_attachment(attachment);
  glGetFramebufferAttachmentParameteriv(target, attachment, I(2), P_(3));
}
void imp_glReadBuffer(void) {
  GLenum buf = I(0);
  glReadBuffer(buf == GL_BACK && fbo_backed_default(GL_READ_FRAMEBUFFER) ? GL_COLOR_ATTACHMENT0 : buf);
}
void imp_glDrawBuffers(void) {
  GLsizei n = I(0);
  const GLenum *bufs = P_(1);
  const GLenum color = GL_COLOR_ATTACHMENT0;
  if (n == 1 && bufs && *bufs == GL_BACK && fbo_backed_default(GL_DRAW_FRAMEBUFFER)) bufs = &color;
  glDrawBuffers(n, bufs);
}
static const GLenum *invalidate_attachments(GLenum target, GLsizei n, const GLenum *src, GLenum dst[3]) {
  // A valid EGL default framebuffer exposes at most COLOR, DEPTH and STENCIL.
  if (n < 1 || n > 3 || !src) return src;
  for (GLsizei i = 0; i < n; i++) {
    if (src[i] == GL_COLOR || src[i] == GL_DEPTH || src[i] == GL_STENCIL) {
      if (!fbo_backed_default(target)) return src;
      for (GLsizei j = 0; j < n; j++) dst[j] = fbo_attachment(src[j]);
      return dst;
    }
  }
  return src;
}
void imp_glInvalidateFramebuffer(void) {
  GLenum tmp[3], target = I(0);
  GLsizei n = I(1);
  glInvalidateFramebuffer(target, n, invalidate_attachments(target, n, P_(2), tmp));
}
void imp_glInvalidateSubFramebuffer(void) {
  GLenum tmp[3], target = I(0);
  GLsizei n = I(1);
  glInvalidateSubFramebuffer(target, n, invalidate_attachments(target, n, P_(2), tmp), I(3), I(4), I(5), I(6));
}

#define DECL_EXIST(name) extern void imp_##name(void) __attribute__((weak));
#define DEF_VOID(name, args) void imp_##name(void) { name args; }
#define DEF_RESULT(name, args) void imp_##name(void) { RET((uintptr_t)name args); }
#define SKIP_ALIAS(name, impl)
GLES_PROCS(DECL_EXIST, DEF_VOID, DEF_RESULT, SKIP_ALIAS)

#define PROC_EXIST(name) { #name, imp_##name },
#define PROC_WRAPPED(name, args) PROC_EXIST(name)
#define PROC_ALIAS(name, impl) { #name, impl },
static const struct { const char *name; rt_fn fn; } procs[] = {
  GLES_PROCS(PROC_EXIST, PROC_WRAPPED, PROC_WRAPPED, PROC_ALIAS)
};
static uint32_t proc_thunks[sizeof procs / sizeof *procs];

uint32_t unity_gles_proc(const char *name) {
  if (webgl && name) {
    unsigned lo = 0, hi = sizeof procs / sizeof *procs;
    while (lo < hi) {
      unsigned mid = lo + (hi - lo) / 2;
      int diff = strcmp(name, procs[mid].name);
      if (diff < 0) hi = mid;
      else if (diff > 0) lo = mid + 1;
      else {
        if (!procs[mid].fn) break;
        pthread_mutex_lock(&egl_lock);
        if (!proc_thunks[mid]) proc_thunks[mid] = rt_host_fn(procs[mid].fn);
        uint32_t addr = proc_thunks[mid];
        pthread_mutex_unlock(&egl_lock);
        return addr;
      }
    }
  }
  return 0;
}

void unity_imp_eglGetProcAddress(void) { RET(unity_gles_proc(ARGP(0))); }

uint32_t unity_egl_proc(const char *name) {
#define EGL_EXPORT(n) {#n, imp_##n, 0}
  static struct { const char *name; void (*call)(void); uint32_t thunk; } exports[] = {
    EGL_EXPORT(eglBindAPI), EGL_EXPORT(eglChooseConfig), EGL_EXPORT(eglCreateContext),
    EGL_EXPORT(eglCreatePbufferSurface), EGL_EXPORT(eglCreateWindowSurface),
    EGL_EXPORT(eglDestroyContext), EGL_EXPORT(eglDestroySurface), EGL_EXPORT(eglGetConfigAttrib),
    EGL_EXPORT(eglGetConfigs), EGL_EXPORT(eglGetCurrentContext), EGL_EXPORT(eglGetCurrentDisplay),
    EGL_EXPORT(eglGetCurrentSurface), EGL_EXPORT(eglGetDisplay), EGL_EXPORT(eglGetError),
    {"eglGetProcAddress", unity_imp_eglGetProcAddress, 0},
    EGL_EXPORT(eglInitialize), EGL_EXPORT(eglMakeCurrent), EGL_EXPORT(eglQueryAPI),
    EGL_EXPORT(eglQueryContext), EGL_EXPORT(eglQueryString), EGL_EXPORT(eglQuerySurface),
    EGL_EXPORT(eglReleaseThread), EGL_EXPORT(eglSurfaceAttrib), EGL_EXPORT(eglSwapBuffers),
    EGL_EXPORT(eglSwapInterval), EGL_EXPORT(eglTerminate),
  };
#undef EGL_EXPORT
  static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
  if (!name) return 0;
  for (unsigned i = 0; i < sizeof exports / sizeof exports[0]; i++) {
    if (strcmp(name, exports[i].name)) continue;
    pthread_mutex_lock(&lock);
    if (!exports[i].thunk) exports[i].thunk = rt_host_fn(exports[i].call);
    uint32_t thunk = exports[i].thunk;
    pthread_mutex_unlock(&lock);
    return thunk;
  }
  return 0;
}
#endif
