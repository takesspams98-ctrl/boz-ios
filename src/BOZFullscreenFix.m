#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#import <mach-o/dyld.h>
#import <math.h>
#import <objc/runtime.h>
#import <stdbool.h>
#import <stdint.h>
#import <stdatomic.h>

// These offsets belong to the SHA-256-pinned BOZ 1.3.5 arm64 executable. The
// build script refuses any other input IPA before embedding this shim.
static const uintptr_t kBOZIwUIViewVtableAddressPointOffset = 0x5cc3c0;
static const uintptr_t kBOZIwUIViewLayoutOffset = 0x4ef3bc;
static const uintptr_t kBOZIwUIViewGetDisplaySizeOffset = 0x4ef398;
static const uintptr_t kBOZIwUIElementArrangeOffset = 0x4caa10;
static const uintptr_t kBOZIwUIViewSingletonOffset = 0x6d4090;
static const size_t kBOZIwUIViewLayoutVtableIndex = 3;
static const size_t kBOZIwUIViewRootOffset = 16;
static const uint32_t kBOZPartsPerMillion = 1000000;

typedef struct {
    int32_t x;
    int32_t y;
} BOZIwVec2;

typedef void (*BOZVoidMethod)(id, SEL);
typedef void (*BOZIwUIViewLayoutFn)(void *view);
typedef uint64_t (*BOZIwUIViewGetDisplaySizeFn)(const void *view);
typedef void (*BOZIwUIElementArrangeFn)(void *element,
                                        const BOZIwVec2 *position,
                                        const BOZIwVec2 *size);

static BOZVoidMethod g_originalMainViewLayoutSubviews;
static BOZVoidMethod g_originalGLViewShow;
static BOZIwUIViewLayoutFn g_originalIwUIViewLayout;

static _Atomic(uint32_t) g_safeLeftPPM;
static _Atomic(uint32_t) g_safeTopPPM;
static _Atomic(uint32_t) g_safeRightPPM;
static _Atomic(uint32_t) g_safeBottomPPM;
static _Atomic(uint32_t) g_safeMetricsGeneration;
static _Atomic(bool) g_iwUIViewHookInstalled;
static _Atomic(bool) g_iwUIViewHookRefused;

static uint32_t g_lastPublishedLeftPPM;
static uint32_t g_lastPublishedTopPPM;
static uint32_t g_lastPublishedRightPPM;
static uint32_t g_lastPublishedBottomPPM;
static bool g_hasPublishedMetrics;

static uint32_t g_lastAppliedGeneration;
static int32_t g_lastLoggedDisplayWidth;
static int32_t g_lastLoggedDisplayHeight;
static BOZIwVec2 g_lastLoggedPosition;
static BOZIwVec2 g_lastLoggedSize;
static bool g_hasLoggedIwUIGeometry;

static void *BOZMainImageOffset(uintptr_t offset)
{
    const struct mach_header *header = _dyld_get_image_header(0);
    if (header == NULL) {
        return NULL;
    }
    return (void *)((uintptr_t)header + offset);
}

static uint32_t BOZInsetPartsPerMillion(CGFloat inset, CGFloat extent)
{
    if (!isfinite(inset) || !isfinite(extent) || inset <= 0.0 || extent <= 0.0) {
        return 0;
    }

    double fraction = (double)inset / (double)extent;
    if (fraction <= 0.0) {
        return 0;
    }
    if (fraction >= 1.0) {
        return kBOZPartsPerMillion;
    }
    return (uint32_t)llround(fraction * kBOZPartsPerMillion);
}

static void BOZPublishSafeMetrics(void)
{
    id<UIApplicationDelegate> delegate = UIApplication.sharedApplication.delegate;
    UIWindow *window = nil;
    if ([delegate respondsToSelector:@selector(window)]) {
        window = delegate.window;
    }
    if (window == nil) {
        return;
    }

    CGRect bounds = window.bounds;
    UIEdgeInsets insets = window.safeAreaInsets;
    uint32_t left = BOZInsetPartsPerMillion(insets.left, bounds.size.width);
    uint32_t top = BOZInsetPartsPerMillion(insets.top, bounds.size.height);
    uint32_t right = BOZInsetPartsPerMillion(insets.right, bounds.size.width);
    uint32_t bottom = BOZInsetPartsPerMillion(insets.bottom, bounds.size.height);

    if (g_hasPublishedMetrics &&
        left == g_lastPublishedLeftPPM &&
        top == g_lastPublishedTopPPM &&
        right == g_lastPublishedRightPPM &&
        bottom == g_lastPublishedBottomPPM) {
        return;
    }

    g_hasPublishedMetrics = true;
    g_lastPublishedLeftPPM = left;
    g_lastPublishedTopPPM = top;
    g_lastPublishedRightPPM = right;
    g_lastPublishedBottomPPM = bottom;

    atomic_store_explicit(&g_safeLeftPPM, left, memory_order_relaxed);
    atomic_store_explicit(&g_safeTopPPM, top, memory_order_relaxed);
    atomic_store_explicit(&g_safeRightPPM, right, memory_order_relaxed);
    atomic_store_explicit(&g_safeBottomPPM, bottom, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_safeMetricsGeneration, 1, memory_order_release);
}

static int32_t BOZScaleInset(int32_t extent, uint32_t partsPerMillion)
{
    if (extent <= 0 || partsPerMillion == 0) {
        return 0;
    }
    uint64_t scaled = (uint64_t)(uint32_t)extent * partsPerMillion;
    return (int32_t)((scaled + kBOZPartsPerMillion / 2) / kBOZPartsPerMillion);
}

static void BOZArrangeIwUIRoot(void *view, bool force)
{
    if (view == NULL || g_originalIwUIViewLayout == NULL) {
        return;
    }

    uint32_t generation = atomic_load_explicit(&g_safeMetricsGeneration,
                                                memory_order_acquire);
    if (!force && generation == g_lastAppliedGeneration) {
        return;
    }

    BOZIwUIViewGetDisplaySizeFn getDisplaySize =
        (BOZIwUIViewGetDisplaySizeFn)BOZMainImageOffset(
            kBOZIwUIViewGetDisplaySizeOffset);
    BOZIwUIElementArrangeFn arrange =
        (BOZIwUIElementArrangeFn)BOZMainImageOffset(
            kBOZIwUIElementArrangeOffset);
    if (getDisplaySize == NULL || arrange == NULL) {
        return;
    }

    uint64_t packedDisplaySize = getDisplaySize(view);
    int32_t displayWidth = (int32_t)(uint32_t)packedDisplaySize;
    int32_t displayHeight = (int32_t)(uint32_t)(packedDisplaySize >> 32);
    if (displayWidth <= 0 || displayHeight <= 0) {
        return;
    }

    int32_t left = BOZScaleInset(
        displayWidth,
        atomic_load_explicit(&g_safeLeftPPM, memory_order_relaxed));
    int32_t top = BOZScaleInset(
        displayHeight,
        atomic_load_explicit(&g_safeTopPPM, memory_order_relaxed));
    int32_t right = BOZScaleInset(
        displayWidth,
        atomic_load_explicit(&g_safeRightPPM, memory_order_relaxed));
    int32_t bottom = BOZScaleInset(
        displayHeight,
        atomic_load_explicit(&g_safeBottomPPM, memory_order_relaxed));

    BOZIwVec2 position = { left, top };
    BOZIwVec2 size = {
        displayWidth - left - right,
        displayHeight - top - bottom,
    };
    if (size.x <= 0 || size.y <= 0) {
        return;
    }

    void *rootElement = (void *)((uint8_t *)view + kBOZIwUIViewRootOffset);
    arrange(rootElement, &position, &size);
    g_lastAppliedGeneration = generation;

    if (!g_hasLoggedIwUIGeometry ||
        displayWidth != g_lastLoggedDisplayWidth ||
        displayHeight != g_lastLoggedDisplayHeight ||
        position.x != g_lastLoggedPosition.x ||
        position.y != g_lastLoggedPosition.y ||
        size.x != g_lastLoggedSize.x ||
        size.y != g_lastLoggedSize.y) {
        g_hasLoggedIwUIGeometry = true;
        g_lastLoggedDisplayWidth = displayWidth;
        g_lastLoggedDisplayHeight = displayHeight;
        g_lastLoggedPosition = position;
        g_lastLoggedSize = size;
        NSLog(@"[BOZFullscreenFix] full-bleed=%dx%d safe-ui={{%d,%d},{%d,%d}}",
              displayWidth, displayHeight, position.x, position.y, size.x, size.y);
    }
}

static void BOZIwUIViewLayout(void *view)
{
    g_originalIwUIViewLayout(view);
    BOZArrangeIwUIRoot(view, true);
}

static void BOZInstallIwUIViewHookIfReady(void)
{
    if (atomic_load_explicit(&g_iwUIViewHookInstalled, memory_order_acquire) ||
        atomic_load_explicit(&g_iwUIViewHookRefused, memory_order_relaxed)) {
        return;
    }

    void **singleton = (void **)BOZMainImageOffset(kBOZIwUIViewSingletonOffset);
    if (singleton == NULL || *singleton == NULL) {
        // The S3E data/BSS and IwUI singleton are initialized after this dylib's
        // constructor. GLView::show is called every frame, so retry later.
        return;
    }

    void **addressPoint = (void **)BOZMainImageOffset(
        kBOZIwUIViewVtableAddressPointOffset);
    void *expectedLayout = BOZMainImageOffset(kBOZIwUIViewLayoutOffset);
    if (addressPoint == NULL || expectedLayout == NULL) {
        return;
    }

    void **layoutSlot = addressPoint + kBOZIwUIViewLayoutVtableIndex;
    void *currentLayout = __atomic_load_n(layoutSlot, __ATOMIC_ACQUIRE);
    if (currentLayout == (void *)BOZIwUIViewLayout) {
        atomic_store_explicit(&g_iwUIViewHookInstalled, true, memory_order_release);
        return;
    }
    if (currentLayout != expectedLayout) {
        atomic_store_explicit(&g_iwUIViewHookRefused, true, memory_order_relaxed);
        NSLog(@"[BOZFullscreenFix] refusing unexpected CIwUIView::Layout=%p",
              currentLayout);
        return;
    }

    g_originalIwUIViewLayout = (BOZIwUIViewLayoutFn)currentLayout;
    if (!__atomic_compare_exchange_n(layoutSlot, &currentLayout,
                                     (void *)BOZIwUIViewLayout, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        g_originalIwUIViewLayout = NULL;
        return;
    }

    atomic_store_explicit(&g_iwUIViewHookInstalled, true, memory_order_release);
    NSLog(@"[BOZFullscreenFix] installed full-bleed CIwUIView safe-root hook");
}

static void BOZApplySafeIwUIIfReady(void)
{
    if (!atomic_load_explicit(&g_iwUIViewHookInstalled, memory_order_acquire)) {
        return;
    }

    void **singleton = (void **)BOZMainImageOffset(kBOZIwUIViewSingletonOffset);
    if (singleton != NULL && *singleton != NULL) {
        BOZArrangeIwUIRoot(*singleton, false);
    }
}

static void BOZMainViewLayoutSubviews(id self, SEL selector)
{
    g_originalMainViewLayoutSubviews(self, selector);
    BOZPublishSafeMetrics();
}

static void BOZGLViewShow(id self, SEL selector)
{
    BOZInstallIwUIViewHookIfReady();
    BOZApplySafeIwUIIfReady();
    g_originalGLViewShow(self, selector);
}

static BOOL BOZPrefersHomeIndicatorAutoHidden(id self, SEL selector)
{
    (void)self;
    (void)selector;
    return YES;
}

static BOOL BOZReplaceInstanceMethod(Class cls, SEL selector, IMP replacement,
                                     IMP *original)
{
    if (cls == Nil) {
        return NO;
    }
    Method method = class_getInstanceMethod(cls, selector);
    if (method == NULL) {
        return NO;
    }

    *original = method_setImplementation(method, replacement);
    return *original != NULL;
}

__attribute__((constructor))
static void BOZInstallFullscreenFix(void)
{
    @autoreleasepool {
        Class mainViewClass = objc_getClass("MainView");
        Class openGLViewClass = objc_getClass("GLView");
        Class controllerClass = objc_getClass("MainViewController");

        BOOL mainLayoutInstalled = BOZReplaceInstanceMethod(
            mainViewClass, @selector(layoutSubviews),
            (IMP)BOZMainViewLayoutSubviews,
            (IMP *)&g_originalMainViewLayoutSubviews);
        BOOL showInstalled = BOZReplaceInstanceMethod(
            openGLViewClass, @selector(show),
            (IMP)BOZGLViewShow,
            (IMP *)&g_originalGLViewShow);

        BOOL homeIndicatorInstalled = NO;
        if (controllerClass != Nil) {
            homeIndicatorInstalled = class_addMethod(
                controllerClass, @selector(prefersHomeIndicatorAutoHidden),
                (IMP)BOZPrefersHomeIndicatorAutoHidden, "c@:");
        }

        BOZPublishSafeMetrics();
        NSLog(@"[BOZFullscreenFix] installed main-layout=%d show=%d "
              "home-indicator=%d",
              mainLayoutInstalled, showInstalled, homeIndicatorInstalled);
    }
}
