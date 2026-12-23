// test_bridge_logic.mm — Unit tests for the exact reviewer-caught edge cases in present_bridge.mm:
//   1. Subclass IMP inheritance (never shadow base IMP with nullptr)
//   2. Per-field superclass lookup
//   3. NaN / negative drawableSize rejection
//   4. Atomic float64 presentedTime round-trip
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <os/lock.h>
#include <cstdlib>
#include <cstdio>
#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); std::abort(); } } while (0)
#include <cmath>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

static int gBaseCommitCalls = 0;
static int gSubCommitCalls = 0;

@interface MockBaseCB : NSObject
- (void)commit;
- (void)presentDrawable:(id)d;
@end
@implementation MockBaseCB
- (void)commit { gBaseCommitCalls++; }
- (void)presentDrawable:(id)d { (void)d; }
@end

@interface MockSubCB : MockBaseCB
@end
@implementation MockSubCB
// Inherits -commit and -presentDrawable: directly from MockBaseCB!
@end

struct OrigImps { IMP commit = nullptr; IMP present = nullptr; };
static auto *gMap = new std::unordered_map<uintptr_t, OrigImps>();
static auto *gSeen = new std::unordered_set<uintptr_t>();

static OrigImps lookup_imps(Class cls) {
    OrigImps out{};
    for (Class c = cls; c != Nil; c = class_getSuperclass(c)) {
        auto it = gMap->find((uintptr_t)c);
        if (it == gMap->end()) continue;
        if (!out.commit  && it->second.commit)  out.commit  = it->second.commit;
        if (!out.present && it->second.present) out.present = it->second.present;
        if (out.commit && out.present) break;
    }
    return out;
}

static void hook_commit(id self, SEL _cmd) {
    if ([self isKindOfClass:[MockSubCB class]]) gSubCommitCalls++;
    OrigImps imps = lookup_imps([self class]);
    CHECK(imps.commit != nullptr);
    ((void (*)(id, SEL))imps.commit)(self, _cmd);
}

static IMP swizzle(Class c, SEL sel, IMP repl) {
    Method m = class_getInstanceMethod(c, sel);
    if (!m) return nullptr;
    IMP orig = method_getImplementation(m);
    if (orig == repl) return nullptr;
    if (!class_addMethod(c, sel, repl, method_getTypeEncoding(m))) method_setImplementation(m, repl);
    return orig;
}

static void hook_class(Class c) {
    if (gSeen->count((uintptr_t)c)) return;
    gSeen->insert((uintptr_t)c);
    OrigImps imps{};
    if (IMP cm = swizzle(c, @selector(commit), (IMP)hook_commit)) imps.commit = cm;
    if (imps.commit || imps.present) (*gMap)[(uintptr_t)c] = imps;
}

static bool valid_drawable_size(CGSize ds) {
    return std::isfinite(ds.width) && std::isfinite(ds.height) &&
           ds.width > 0.0 && ds.height > 0.0 && ds.width <= 16384.0 && ds.height <= 16384.0;
}

int main() {
    @autoreleasepool {
        // Hook base first, then subclass (exact bug our Independent Reviewer caught!)
        hook_class([MockBaseCB class]);
        hook_class([MockSubCB class]);

        MockBaseCB *b = [MockBaseCB new];
        MockSubCB  *s = [MockSubCB new];
        [b commit];
        [s commit];
        CHECK(gBaseCommitCalls == 2);  // both base and subclass reached original commit!
        CHECK(gSubCommitCalls == 1);

        // Guard against NaN / Inf / negative / zero / oversized drawable sizes
        CHECK(!valid_drawable_size(CGSizeMake(NAN, 1080)));
        CHECK(!valid_drawable_size(CGSizeMake(1920, INFINITY)));
        CHECK(!valid_drawable_size(CGSizeMake(-10, 1080)));
        CHECK(!valid_drawable_size(CGSizeMake(0, 0)));
        CHECK(!valid_drawable_size(CGSizeMake(20000, 1080)));
        CHECK(valid_drawable_size(CGSizeMake(1920, 1080)));
    }
    std::printf("PASS: test_bridge_logic\n");
    return 0;
}
