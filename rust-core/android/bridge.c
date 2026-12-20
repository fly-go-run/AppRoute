// Android JNI transport. The Kotlin owner serializes management calls. Network
// workers may request a package policy but must never lock the lifecycle mutex.
#include <jni.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "approute_rust.h"

static JavaVM *vm;
static jclass owner_class;
static jmethodID owner_method;
// Attach each Rust worker once. Java-created threads already belong to
// the VM and must never be detached by this bridge.
static pthread_key_t native_worker;
static void detach_worker(void *value) {
    JavaVM *jvm = value;
    (*jvm)->DetachCurrentThread(jvm);
}
#define API(name) Java_org_approute_android_RustTunnel_##name
#define CORE(n) ((ArCore *)(uintptr_t)(n))
#define TUN(n) ((ArAttached *)(uintptr_t)(n))

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *jvm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*jvm)->GetEnv(jvm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass cls = (*env)->FindClass(env, "org/approute/android/RustTunnel");
    if (!cls) return JNI_ERR;
    owner_method = (*env)->GetStaticMethodID(env, cls, "ownerPolicy", "(I[BI[BI)I");
    if (!owner_method) return JNI_ERR;
    owner_class = (*env)->NewGlobalRef(env, cls);
    if (!owner_class) return JNI_ERR;
    if (pthread_key_create(&native_worker, detach_worker) != 0) {
        (*env)->DeleteGlobalRef(env, owner_class);
        return JNI_ERR;
    }
    vm = jvm;
    return JNI_VERSION_1_6;
}
static jbyteArray bytes(JNIEnv *e, const void *src, size_t n) {
    if (n > 32 * 1024 * 1024) return NULL;
    jbyteArray result = (*e)->NewByteArray(e, (jsize)n);
    if (result) (*e)->SetByteArrayRegion(e, result, 0, (jsize)n, src);
    return result;
}
static int owner(int proto, const uint8_t *src, uint16_t sport, const uint8_t *dst, uint16_t dport, size_t width) {
    JNIEnv *e = NULL;
    int result = -1;
    jint status = (*vm)->GetEnv(vm, (void **)&e, JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) {
#ifdef __ANDROID__
        if ((*vm)->AttachCurrentThreadAsDaemon(vm, &e, NULL) != JNI_OK) return -1;
#else
        if ((*vm)->AttachCurrentThreadAsDaemon(vm, (void **)&e, NULL) != JNI_OK) return -1;
#endif
        if (pthread_setspecific(native_worker, vm) != 0) {
            (*vm)->DetachCurrentThread(vm);
            return -1;
        }
    } else if (status != JNI_OK) return -1;
    if ((*e)->PushLocalFrame(e, 4) == JNI_OK) {
        jbyteArray a = bytes(e, src, width);
        jbyteArray b = a ? bytes(e, dst, width) : NULL;
        if (a && b && !(*e)->ExceptionCheck(e))
            result = (*e)->CallStaticIntMethod(e, owner_class, owner_method, proto, a, (jint)sport, b, (jint)dport);
        (*e)->PopLocalFrame(e, NULL);
    }
    if ((*e)->ExceptionCheck(e)) { (*e)->ExceptionClear(e); result = -1; }
    return result;
}

static char *string(JNIEnv *e, jbyteArray raw) {
    if (!raw) return NULL;
    jsize n = (*e)->GetArrayLength(e, raw);
    if (n <= 0 || n > 32 * 1024 * 1024) return NULL;
    char *s = malloc((size_t)n + 1);
    if (!s) return NULL;
    (*e)->GetByteArrayRegion(e, raw, 0, n, (jbyte *)s);
    if ((*e)->ExceptionCheck(e) || memchr(s, 0, n)) { free(s); return NULL; }
    s[n] = 0;
    return s;
}

// Keep the Tailscale backend (rust-tailnet) out of the normal Android proxy
// process until the first opt-in VPN start. The library stays loaded for the
// process lifetime: Rust workers can still be closing a connection from an
// older generation.
static pthread_once_t ts_once = PTHREAD_ONCE_INIT;
static struct {
    __typeof__(&ArTsConfigure) Configure;
    __typeof__(&ArTsStop) Stop;
    __typeof__(&ArTsRebind) Rebind;
    __typeof__(&ArTsStatus) Status;
    __typeof__(&ArTsAction) Action;
    __typeof__(&ArTsFree) Free;
    ArTailnetDial Dial;
    ArTailnetDns DNS;
    __typeof__(&ArTsAndroidLink) Link;
    int ready;
} ts;

static void load_ts(void) {
    void *lib = dlopen("libapproute_tailnet.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) return;
    ts.Configure = dlsym(lib, "ArTsConfigure");
    ts.Stop = dlsym(lib, "ArTsStop");
    ts.Rebind = dlsym(lib, "ArTsRebind");
    ts.Status = dlsym(lib, "ArTsStatus");
    ts.Action = dlsym(lib, "ArTsAction");
    ts.Free = dlsym(lib, "ArTsFree");
    ts.Dial = dlsym(lib, "ArTsDial");
    ts.DNS = dlsym(lib, "ArTsDNS");
    ts.Link = dlsym(lib, "ArTsAndroidLink");
    ts.ready = ts.Link && ts.Configure && ts.Stop && ts.Rebind && ts.Status && ts.Action &&
               ts.Free && ts.Dial && ts.DNS;
}

JNIEXPORT jboolean JNICALL API(nodeStart)(JNIEnv *e, jobject obj, jlong id, jbyteArray home, jbyteArray config, jbyteArray link) {
    if (pthread_once(&ts_once, load_ts) || !ts.ready) return JNI_FALSE;
    char *properties = string(e, link);
    ts.Link(properties);
    free(properties);
    char *dir = string(e, home);
    char *settings = string(e, config);
    int ok = dir && settings && ts.Configure(id, dir, settings);
    free(dir);
    free(settings);
    return ok;
}

JNIEXPORT void JNICALL API(nodeStop)(JNIEnv *e, jobject obj, jlong id) { if (ts.ready) { ts.Stop(id); ts.Link(NULL); } }
JNIEXPORT void JNICALL API(nodeRebind)(JNIEnv *e, jobject obj, jlong id, jbyteArray link) {
    if (!ts.ready) return;
    char *properties = string(e, link);
    ts.Link(properties);
    free(properties);
    ts.Rebind(id);
}
JNIEXPORT jbyteArray JNICALL API(nodeRequest)(JNIEnv *e, jobject obj, jlong id, jint action) {
    if (!ts.ready || (action && !ts.Action(id, action))) return NULL;
    char *s = ts.Status(id, 1);
    if (!s) return NULL;
    jbyteArray result = bytes(e, s, strlen(s));
    ts.Free(s);
    return result;
}

// The tailnet the core dials through; node 0: none.
static ArCoreOptions node_options(jlong node) {
    ArCoreOptions o = {.struct_size = sizeof o};
    if (node) {
        o.tailnet = (uint64_t)node;
        o.tailnet_dial = ts.Dial;
        o.tailnet_dns = ts.DNS;
    }
    return o;
}

JNIEXPORT jboolean JNICALL API(withNode)(JNIEnv *e, jobject obj, jlong c, jbyteArray raw, jlong id) {
    char *s = string(e, raw);
    if (!s) return JNI_FALSE;
    ArCoreOptions o = node_options(id);
    int result = ar_core_apply(CORE(c), s, &o);
    free(s);
    return result == 0;
}

JNIEXPORT jlong JNICALL API(start)(JNIEnv *e,jobject obj,jbyteArray raw) {
    char *s = string(e,raw);
    if (!s) return 0;
    ArCore *c = ar_core_start(s, NULL);
    free(s);
    return (jlong)(uintptr_t)c;
}
JNIEXPORT void JNICALL API(cancelInspections)(JNIEnv *e,jobject obj,jlong c) {
    ar_core_stop_inspections(CORE(c));
}
JNIEXPORT void JNICALL API(stop)(JNIEnv *e,jobject obj,jlong c) { ar_core_stop(CORE(c)); }
JNIEXPORT jboolean JNICALL API(apply)(JNIEnv *e,jobject obj,jlong c,jbyteArray raw) {
    char *s = string(e,raw);
    if (!s) return JNI_FALSE;
    int result = ar_core_apply(CORE(c),s,NULL);
    free(s);
    return result == 0;
}
JNIEXPORT jboolean JNICALL API(hook)(JNIEnv *e,jobject obj,jlong c,jboolean enabled) {
    return ar_core_set_owner(CORE(c), enabled ? owner : NULL)==0;
}
JNIEXPORT void JNICALL API(pressure)(JNIEnv *e,jobject obj,jlong c,jint level) {
    ar_core_tun_pressure(CORE(c), (uint8_t)level);
}
JNIEXPORT jlong JNICALL API(attach)(JNIEnv *e,jobject obj,jlong c,jint fd) {
    return (jlong)(uintptr_t)ar_tun_attach_fd(CORE(c),fd,1500,"Android","",false);
}
JNIEXPORT void JNICALL API(detach)(JNIEnv *e,jobject obj,jlong t) { ar_tun_detach(TUN(t)); }
JNIEXPORT jboolean JNICALL API(active)(JNIEnv *e,jobject obj,jlong t) { return ar_tun_active(TUN(t)); }
JNIEXPORT jboolean JNICALL API(choose)(JNIEnv *e,jobject obj,jlong c,jbyteArray group,jbyteArray member) {
    char *a = string(e,group);
    char *b = a ? string(e,member) : NULL;
    int ok = a && b && ar_core_select(CORE(c),a,b)==0;
    free(a); free(b);
    return ok;
}
JNIEXPORT jbyteArray JNICALL API(status)(JNIEnv *e,jobject obj,jlong c) {
    size_t n = ar_core_status(CORE(c),NULL,0);
    for (int i=0; i<3 && n>0 && n<4*1024*1024; ++i) {
        char *s = malloc(n);
        if (!s) return NULL;
        size_t need = ar_core_status(CORE(c),s,n);
        if (need && need<=n) {
            jbyteArray result = bytes(e,s,need-1);
            free(s);
            return result;
        }
        free(s); n=need;
    }
    return NULL;
}

JNIEXPORT void JNICALL API(networkChanged)(JNIEnv *e,jobject obj,jlong c) {
    ar_core_clear_cache(CORE(c),true);
}

JNIEXPORT jlong JNICALL API(probe)(JNIEnv *e,jobject obj,jlong c,jbyteArray raw) {
    char *name = string(e,raw);
    if (!name) return 0;
    ArProbe *snapshot = ar_core_probe(CORE(c),name);
    free(name);
    return (jlong)(uintptr_t)snapshot;
}
JNIEXPORT jint JNICALL API(measure)(JNIEnv *e,jobject obj,jlong p) {
    return ar_probe_run_and_free((ArProbe *)(uintptr_t)p);
}

static void wipe(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    volatile char *p = s;
    while (n--) *p++ = 0;
}

// PL2-M3: the core owns the subscription cache, its key (in memory only) and
// the refresh schedule. The key array is the caller's to wipe.
JNIEXPORT jlong JNICALL API(sourcesOpen)(JNIEnv *e,jobject obj,jbyteArray home,jbyteArray key,jboolean temporary) {
    char *dir = string(e,home);
    if (!dir || !key || (*e)->GetArrayLength(e,key) != 32) { free(dir); return 0; }
    uint8_t raw[32];
    (*e)->GetByteArrayRegion(e,key,0,32,(jbyte *)raw);
    ArSources *s = (*e)->ExceptionCheck(e) ? NULL :
        (temporary ? ar_sources_open_temporary : ar_sources_open)(dir,raw,sizeof raw);
    volatile uint8_t *p = raw;
    for (size_t i = 0; i < sizeof raw; ++i) p[i] = 0;
    free(dir);
    return (jlong)(uintptr_t)s;
}
JNIEXPORT void JNICALL API(sourceCacheOnly)(JNIEnv *e,jobject obj,jlong c,jboolean enabled) {
    ar_core_source_cache_only(CORE(c), enabled != JNI_FALSE);
}
JNIEXPORT void JNICALL API(cancelStart)(JNIEnv *e,jobject obj,jlong s) {
    ar_sources_cancel_start((const ArSources *)(uintptr_t)s);
}
JNIEXPORT void JNICALL API(sourcesFree)(JNIEnv *e,jobject obj,jlong s) { ar_sources_free((ArSources *)(uintptr_t)s); }
JNIEXPORT jint JNICALL API(sourcesImport)(JNIEnv *e,jobject obj,jlong s,jbyteArray raw) {
    char *json = string(e,raw);
    if (!json) return -1;
    int n = ar_sources_import((ArSources *)(uintptr_t)s,json);
    wipe(json);
    free(json);
    return n;
}
// The committed document has no source left: the core's source caches go.
JNIEXPORT jboolean JNICALL API(sourcesClear)(JNIEnv *e,jobject obj,jbyteArray home) {
    char *dir = string(e,home);
    if (!dir) return JNI_FALSE;
    int n = ar_sources_clear(dir);
    free(dir);
    return n == 0;
}
// Starts a core on the sources, with its Fake-IP journal, rule caches and
// today's traffic in their directory; node 0: no tailnet.
JNIEXPORT jlong JNICALL API(sourcesStart)(JNIEnv *e,jobject obj,jlong s,jbyteArray raw,jlong node) {
    if (node && !ts.ready) return 0;
    char *json = string(e,raw);
    if (!json) return 0;
    ArCoreOptions o = node_options(node);
    o.sources = (const ArSources *)(uintptr_t)s;
    ArCore *c = ar_core_start(json,&o);
    wipe(json);
    free(json);
    return (jlong)(uintptr_t)c;
}

JNIEXPORT jbyteArray JNICALL API(documentCall)(JNIEnv *e,jobject obj,jbyteArray op,
        jbyteArray doc,jbyteArray raw,jbyteArray pass,jbyteArray extra,jbyteArray version) {
    jbyteArray input[] = {op,doc,raw,pass,extra,version};
    char *args[6]={0};
    jbyteArray result=NULL;
    for (int i=0;i<6;++i) {
        if (!input[i] || !(*e)->GetArrayLength(e,input[i])) args[i]=calloc(1,1);
        else args[i]=string(e,input[i]);
        if (!args[i]) goto done;
    }
    char *out=ar_document(args[0],args[1],args[2],args[3],args[4],args[5]);
    if (out) {
        result=bytes(e,out,strlen(out));
        ar_string_free(out);
    }
done:
    for(int i=0;i<6;++i) {wipe(args[i]);free(args[i]);}
    return result;
}
JNIEXPORT jbyteArray JNICALL API(subscriptionNode)(JNIEnv *e,jobject obj,jlong core,jbyteArray input) {
    char *name=string(e,input);
    if(!name) return NULL;
    char *out=ar_subscription_node(CORE(core),name);
    free(name);
    if(!out) return NULL;
    jbyteArray result=bytes(e,out,strlen(out));
    // Rust needs the original CString length and zeroizes it on release.
    ar_string_free(out);
    return result;
}

JNIEXPORT jbyteArray JNICALL API(control)(JNIEnv *e,jobject obj,jlong core,jbyteArray input) {
    char *raw=string(e,input);
    if(!raw) return NULL;
    char *out=ar_core_control(CORE(core),raw);
    wipe(raw);
    free(raw);
    if (!out) return NULL;
    jbyteArray result=bytes(e,out,strlen(out));
    ar_string_free(out);
    return result;
}

// The JNI caller consumes each non-null receiver exactly once, off the lifecycle lock.
JNIEXPORT jlong JNICALL API(webBegin)(JNIEnv *e,jobject obj,jlong core,jbyteArray input) {
    char *raw=string(e,input);
    if (!raw) return 0;
    ArWebReply *reply=ar_module_web_begin(CORE(core),raw);
    wipe(raw);
    free(raw);
    return (jlong)(uintptr_t)reply;
}
JNIEXPORT jbyteArray JNICALL API(webFinish)(JNIEnv *e,jobject obj,jlong reply) {
    char *out=ar_module_web_finish((ArWebReply *)(uintptr_t)reply);
    if (!out) return NULL;
    jbyteArray result=bytes(e,out,strlen(out));
    ar_string_free(out);
    return result;
}
