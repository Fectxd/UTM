//
// Copyright © 2020 osy. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

#import <dlfcn.h>
#import <TargetConditionals.h>
#import "UTMLogging.h"
#import "UTMQemuSystem.h"

#if TARGET_OS_IPHONE
#import <dirent.h>
#import <errno.h>
#import <fcntl.h>
#import <limits.h>
#import <stdarg.h>
#import <stdio.h>
#import <string.h>
#import <sys/mman.h>
#import <unistd.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>

/*
 * shm_open fallback for iOS.
 *
 * virglrenderer (blob/ring memory, Neptune) and DXMT/directx-native (shared
 * textures) create POSIX shared memory with shm_open() under the
 * "APP_SANDBOX_GROUP_ID/" prefix. The iOS sandbox only allows that when the
 * app really holds that app group entitlement; a sideloaded/re-signed build
 * often does not, so shm_open() fails with EPERM, Neptune contexts never get
 * created and the 3D scanout stays black.
 *
 * QEMU and the render server all run inside this process on iOS, so an
 * ordinary file in the app's temporary folder can stand in for the shm
 * object: callers only use the fd (ftruncate/mmap/dup) and unlink the name
 * right after creating it. We redirect shm_open/shm_unlink in every image
 * of the app bundle; the real call is always tried first.
 */
static int (*utm_real_shm_open)(const char *, int, ...);
static int (*utm_real_shm_unlink)(const char *);
static char utm_shm_dir[PATH_MAX];
static const char *utm_bundle_path;
static size_t utm_bundle_path_len;
static int utm_shm_fallback_logged;
static volatile int utm_shm_images_hooked;
static volatile int utm_shm_pointers_hooked;
static volatile int utm_shm_calls_logged;
static char utm_shm_logfile[PATH_MAX];

/* also written to Documents/utm-shm-hook.txt (Files app) since stderr is only
 * captured while a VM runs */
static void utm_shm_log(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    if (utm_shm_logfile[0]) {
        FILE *f = fopen(utm_shm_logfile, "a");
        if (f) {
            va_start(ap, fmt);
            vfprintf(f, fmt, ap);
            va_end(ap);
            fclose(f);
        }
    }
}

static void utm_shm_path(char *out, size_t n, const char *name) {
    char clean[NAME_MAX];
    size_t j = 0;
    for (size_t i = 0; name[i] && j + 1 < sizeof(clean); i++) {
        clean[j++] = (name[i] == '/') ? '_' : name[i];
    }
    clean[j] = '\0';
    snprintf(out, n, "%s/utmshm_%s", utm_shm_dir, clean);
}

static int utm_shm_open(const char *name, int oflag, ...) {
    mode_t mode = 0600;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int fd = utm_real_shm_open(name, oflag, mode);
    int err = errno;
    if (utm_shm_calls_logged < 8) {
        utm_shm_calls_logged++;
        utm_shm_log("UTM shm hook: shm_open(%s, 0x%x) = %d (errno %d)\n", name, oflag, fd, fd < 0 ? err : 0);
    }
    errno = err;
    if (fd >= 0 || (err != EPERM && err != EACCES)) {
        return fd;
    }
    char path[PATH_MAX];
    utm_shm_path(path, sizeof(path), name);
    fd = open(path, oflag | O_CLOEXEC, mode);
    if (!utm_shm_fallback_logged) {
        utm_shm_fallback_logged = 1;
        utm_shm_log("UTM: shm_open(%s) denied by sandbox, using file fallback in %s (fd %d)\n",
                name, utm_shm_dir, fd);
    }
    return fd;
}

static int utm_shm_unlink(const char *name) {
    int ret = utm_real_shm_unlink(name);
    if (ret == 0) {
        return 0;
    }
    int saved = errno;
    char path[PATH_MAX];
    utm_shm_path(path, sizeof(path), name);
    if (unlink(path) == 0) {
        return 0;
    }
    errno = saved;
    return ret;
}

/* Point the image's imported shm_open/shm_unlink (GOT / lazy pointers) at our functions. */
static void utm_shm_rebind_image(const struct mach_header *header, intptr_t slide) {
    if (header->magic != MH_MAGIC_64) {
        return;
    }
    Dl_info info;
    if (!dladdr(header, &info) || !info.dli_fname ||
        strncmp(info.dli_fname, utm_bundle_path, utm_bundle_path_len) != 0) {
        return; // only our own frameworks, never system libraries
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)header;
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    const struct symtab_command *symtab = NULL;
    const struct dysymtab_command *dysymtab = NULL;
    const struct segment_command_64 *linkedit = NULL;
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize)) {
        if (lc->cmd == LC_SYMTAB) {
            symtab = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab = (const struct dysymtab_command *)lc;
        } else if (lc->cmd == LC_SEGMENT_64 &&
                   strcmp(((const struct segment_command_64 *)lc)->segname, SEG_LINKEDIT) == 0) {
            linkedit = (const struct segment_command_64 *)lc;
        }
    }
    if (!symtab || !dysymtab || !linkedit || !dysymtab->nindirectsyms) {
        return;
    }
    int hooked_here = 0;
    uintptr_t base = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
    const struct nlist_64 *syms = (const struct nlist_64 *)(base + symtab->symoff);
    const char *strs = (const char *)(base + symtab->stroff);
    const uint32_t *indirect = (const uint32_t *)(base + dysymtab->indirectsymoff);
    lc = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) {
            continue;
        }
        const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
        const struct section_64 *sect = (const struct section_64 *)(seg + 1);
        for (uint32_t k = 0; k < seg->nsects; k++, sect++) {
            uint32_t type = sect->flags & SECTION_TYPE;
            if (type != S_NON_LAZY_SYMBOL_POINTERS && type != S_LAZY_SYMBOL_POINTERS) {
                continue;
            }
            void **ptrs = (void **)((uintptr_t)slide + sect->addr);
            uint32_t count = (uint32_t)(sect->size / sizeof(void *));
            for (uint32_t j = 0; j < count; j++) {
                uint32_t idx = sect->reserved1 + j;
                if (idx >= dysymtab->nindirectsyms) {
                    break;
                }
                uint32_t si = indirect[idx];
                if ((si & (INDIRECT_SYMBOL_ABS | INDIRECT_SYMBOL_LOCAL)) || si >= symtab->nsyms) {
                    continue;
                }
                const char *sym = strs + syms[si].n_un.n_strx;
                void *replacement = NULL;
                if (strcmp(sym, "_shm_open") == 0) {
                    replacement = (void *)utm_shm_open;
                } else if (strcmp(sym, "_shm_unlink") == 0) {
                    replacement = (void *)utm_shm_unlink;
                }
                if (!replacement) {
                    continue;
                }
                vm_address_t page = (vm_address_t)&ptrs[j] & ~(vm_address_t)(vm_page_size - 1);
                if (vm_protect(mach_task_self(), page, vm_page_size, 0,
                               VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {
                    continue;
                }
                ptrs[j] = replacement;
                vm_protect(mach_task_self(), page, vm_page_size, 0, VM_PROT_READ);
                if (ptrs[j] == replacement) {
                    utm_shm_pointers_hooked++;
                    hooked_here = 1;
                }
            }
        }
    }
    if (hooked_here) {
        utm_shm_images_hooked++;
        utm_shm_log("UTM shm hook: rebound %s\n", info.dli_fname);
    }
}

static void utm_shm_report(void) {
    utm_shm_log("UTM shm hook: active=%d images=%d pointers=%d dir=%s\n",
            utm_real_shm_open != NULL, utm_shm_images_hooked, utm_shm_pointers_hooked, utm_shm_dir);
}

__attribute__((constructor))
static void utm_shm_fallback_init(void) {
    utm_real_shm_open = (int (*)(const char *, int, ...))dlsym(RTLD_DEFAULT, "shm_open");
    utm_real_shm_unlink = (int (*)(const char *))dlsym(RTLD_DEFAULT, "shm_unlink");
    if (!utm_real_shm_open || !utm_real_shm_unlink) {
        return;
    }
    const char *tmp = getenv("TMPDIR");
    snprintf(utm_shm_dir, sizeof(utm_shm_dir), "%s", (tmp && tmp[0]) ? tmp : "/tmp");
    size_t len = strlen(utm_shm_dir);
    if (len > 1 && utm_shm_dir[len - 1] == '/') {
        utm_shm_dir[len - 1] = '\0';
    }
    /* drop files a killed session left behind */
    char cmd_dir[PATH_MAX];
    snprintf(cmd_dir, sizeof(cmd_dir), "%s", utm_shm_dir);
    DIR *dir = opendir(cmd_dir);
    if (dir) {
        struct dirent *de;
        while ((de = readdir(dir))) {
            if (strncmp(de->d_name, "utmshm_", 7) == 0) {
                char path[PATH_MAX];
                snprintf(path, sizeof(path), "%s/%s", cmd_dir, de->d_name);
                unlink(path);
            }
        }
        closedir(dir);
    }
    const char *bundle = [[[NSBundle mainBundle] bundlePath] fileSystemRepresentation];
    if (!bundle) {
        return;
    }
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (docs) {
        snprintf(utm_shm_logfile, sizeof(utm_shm_logfile), "%s/utm-shm-hook.txt", docs.fileSystemRepresentation);
        unlink(utm_shm_logfile);
        utm_shm_log("UTM shm hook (shmfix-v2): init, bundle %s\n", bundle);
    }
    utm_bundle_path = strdup(bundle);
    utm_bundle_path_len = strlen(utm_bundle_path);
    /* called for every image already loaded and every one dlopen()ed later (QEMU, DXMT) */
    _dyld_register_func_for_add_image(utm_shm_rebind_image);
}
#endif

@interface UTMQemuSystem ()

@property (nonatomic) NSString *architecture;
@property (nonatomic) NSMutableDictionary<NSString *, NSString *> *mutableEnvironment;

@end

@implementation UTMQemuSystem {
    int (*_qemu_init)(int, const char *[], const char *[]);
    void (*_qemu_main_loop)(void);
    void (*_qemu_cleanup)(void);
}

static int startQemu(UTMProcess *process, int argc, const char *argv[], const char *envp[]) {
    UTMQemuSystem *self = (UTMQemuSystem *)process;
    int ret = self->_qemu_init(argc, argv, envp);
    if (ret != 0) {
        return ret;
    }
    self->_qemu_main_loop();
    self->_qemu_cleanup();
    return 0;
}

- (void)setRendererBackend:(UTMQEMURendererBackend)rendererBackend {
    _rendererBackend = rendererBackend;
    switch (rendererBackend) {
        case kQEMURendererBackendDefault:
        case kQEMURendererBackendAngleMetal:
            self.mutableEnvironment[@"ANGLE_DEFAULT_PLATFORM"] = @"metal";
            break;
        case kQEMURendererBackendAngleGL:
        default:
            [self.mutableEnvironment removeObjectForKey:@"ANGLE_DEFAULT_PLATFORM"];
            break;
    }
}

- (void)setVulkanDriver:(UTMQEMUVulkanDriver)vulkanDriver {
    NSURL *vulkanIcds = [[NSBundle.mainBundle URLForResource:@"vulkan" withExtension:nil] URLByAppendingPathComponent:@"icd.d" isDirectory:YES];
    NSURL *driver;
    switch (vulkanDriver) {
        case kQEMUVulkanDriverDefault:
        case kQEMUVulkanDriverMoltenVK:
            driver = [vulkanIcds URLByAppendingPathComponent:@"MoltenVK_icd.json"];
            break;
        case kQEMUVulkanDriverKosmicKrisp:
            driver = [vulkanIcds URLByAppendingPathComponent:@"kosmickrisp_mesa_icd.json"];
            break;
        case kQEMUVulkanDriverDisabled:
        default:
            driver = nil;
            break;
    }
    if (driver) {
        self.mutableEnvironment[@"VK_DRIVER_FILES"] = driver.path;
        self.resources = [self.resources arrayByAddingObject:driver];
        _vulkanDriver = vulkanDriver;
    } else {
        [self.mutableEnvironment removeObjectForKey:@"VK_DRIVER_FILES"];
        _vulkanDriver = kQEMUVulkanDriverDisabled;
    }
}

- (void)setDirectXDriver:(UTMQEMUDirectXDriver)directXDriver {
    NSString *backend;
    NSString *frameworkName;
    NSURL *library;
    if (@available(macOS 13, iOS 16, *)) {
    } else {
        return;
    }
    NSURL *bundleURL = NSBundle.mainBundle.bundleURL;
#if TARGET_OS_OSX
    NSURL *contentsURL = [bundleURL URLByAppendingPathComponent:@"Contents" isDirectory:YES];
    NSString *versionPath = @"Versions/A/";
#else
    NSURL *contentsURL = bundleURL;
    NSString *versionPath = @"";
#endif
    NSURL *frameworksURL = [contentsURL URLByAppendingPathComponent:@"Frameworks" isDirectory:YES];
    NSString *d3dMetal = @"D3DMetal";
    NSURL *d3dMetalURL = [frameworksURL URLByAppendingPathComponent:[NSString stringWithFormat:@"%@.framework/%@%@", d3dMetal, versionPath, d3dMetal] isDirectory:NO];
    if (directXDriver == kQEMUDirectXDriverDefault) {
        if (@available(macOS 14, *)) {
            if ([NSFileManager.defaultManager fileExistsAtPath:d3dMetalURL.path]) {
                directXDriver = kQEMUDirectXDriverD3DMetal;
            }
        }
    }
    switch (directXDriver) {
        case kQEMUDirectXDriverDefault:
        case kQEMUDirectXDriverDXMT:
            backend = @"dxmt";
            frameworkName = @"dxmt-native";
            break;
        case kQEMUDirectXDriverD3DMetal:
            backend = @"d3dmetal";
            frameworkName = @"d3dmetal-native";
            break;
        case kQEMUDirectXDriverDisabled:
        default:
            break;
    }
    if (frameworkName) {
        library = [frameworksURL URLByAppendingPathComponent:[NSString stringWithFormat:@"%@.framework/%@%@", frameworkName, versionPath, frameworkName] isDirectory:NO];
        if (![NSFileManager.defaultManager fileExistsAtPath:library.path]) {
            UTMLog(@"DirectX driver '%@' is not available in this build", backend);
            backend = nil;
            library = nil;
        } else if (directXDriver == kQEMUDirectXDriverD3DMetal) {
            self.mutableEnvironment[@"D3DMETAL_FRAMEWORK_PATH"] = d3dMetalURL.path;
            self.resources = [self.resources arrayByAddingObject:d3dMetalURL];
        }
    }
    if (backend && library) {
        self.mutableEnvironment[@"NPT_D3D11_LIBRARY_PATH"] = library.path;
        self.mutableEnvironment[@"NPT_D3D12_LIBRARY_PATH"] = library.path;
        self.mutableEnvironment[@"NPT_DXGI_LIBRARY_PATH"] = library.path;
        self.mutableEnvironment[@"NPT_BACKEND"] = backend;
        if (directXDriver == kQEMUDirectXDriverD3DMetal) {
            self.mutableEnvironment[@"NPT_CAPSET_D3D12"] = @"1";
        }
        self.resources = [self.resources arrayByAddingObject:library];
        _directXDriver = directXDriver;
    } else {
        [self.mutableEnvironment removeObjectForKey:@"NPT_D3D11_LIBRARY_PATH"];
        [self.mutableEnvironment removeObjectForKey:@"NPT_D3D12_LIBRARY_PATH"];
        [self.mutableEnvironment removeObjectForKey:@"NPT_DXGI_LIBRARY_PATH"];
        [self.mutableEnvironment removeObjectForKey:@"NPT_BACKEND"];
        [self.mutableEnvironment removeObjectForKey:@"NPT_CAPSET_D3D12"];
        [self.mutableEnvironment removeObjectForKey:@"D3DMETAL_FRAMEWORK_PATH"];
        _directXDriver = kQEMUDirectXDriverDisabled;
    }
}

- (void)setShmemDirectoryURL:(NSURL *)shmemDirectoryURL {
    _shmemDirectoryURL = shmemDirectoryURL;
    if (shmemDirectoryURL) {
        self.mutableEnvironment[@"XDG_RUNTIME_DIR"] = shmemDirectoryURL.path;
    } else {
        [self.mutableEnvironment removeObjectForKey:@"XDG_RUNTIME_DIR"];
    }
}

- (void)setAppSandboxGroupId:(NSString *)appSandboxGroupId {
    _appSandboxGroupId = appSandboxGroupId;
#if TARGET_OS_IPHONE
    utm_shm_report();
#endif
    if (appSandboxGroupId) {
        self.mutableEnvironment[@"APP_SANDBOX_GROUP_ID"] = appSandboxGroupId;
    } else {
        [self.mutableEnvironment removeObjectForKey:@"APP_SANDBOX_GROUP_ID"];
    }
}

- (NSPipe *)standardOutput {
    return self.logging.standardOutput;
}

- (void)setStandardOutput:(NSPipe *)standardOutput {
    [self doesNotRecognizeSelector:_cmd];
}

- (NSPipe *)standardError {
    return self.logging.standardError;
}

- (void)setStandardError:(NSPipe *)standardError {
    [self doesNotRecognizeSelector:_cmd];
}

- (void)setLogging:(QEMULogging *)logging {
    _logging = logging;
    [logging writeLine:[NSString stringWithFormat:@"Launching: qemu-system-%@%@\n", self.architecture, self.arguments]];
    [logging writeLine:@"Environment variables:\n"];
    [self.environment enumerateKeysAndObjectsUsingBlock:^(NSString *key, NSString *value, BOOL *stop) {
        [logging writeLine:[NSString stringWithFormat:@"    %@=%@\n", key, value]];
    }];
}

- (void)setHasDebugLog:(BOOL)hasDebugLog {
    _hasDebugLog = hasDebugLog;
    /* The graphics API validation layers are not loggers: they wrap every
     * Metal object and validate every call, which costs far more than the
     * drivers they wrap (measured: a 3D benchmark loses ~20% of its frame
     * rate with them on). Verbose logging must stay usable for performance
     * bug reports, so validation is a separate opt-in:
     *   defaults write com.utmapp.UTM GraphicsValidation -bool YES
     */
    BOOL hasGraphicsValidation = hasDebugLog &&
        [NSUserDefaults.standardUserDefaults boolForKey:@"GraphicsValidation"];
    if (hasGraphicsValidation) {
        self.mutableEnvironment[@"MTL_DEBUG_LAYER"] = @"1";
        self.mutableEnvironment[@"MTL_DEBUG_LAYER_ERROR_MODE"] = @"nslog";
        self.mutableEnvironment[@"ANGLE_METAL_DEBUG_BINDINGS"] = @"1";
    } else {
        [self.mutableEnvironment removeObjectForKey:@"MTL_DEBUG_LAYER"];
        [self.mutableEnvironment removeObjectForKey:@"MTL_DEBUG_LAYER_ERROR_MODE"];
        [self.mutableEnvironment removeObjectForKey:@"ANGLE_METAL_DEBUG_BINDINGS"];
    }
    if (hasDebugLog) {
#if TARGET_OS_OSX // FIXME: verbose logging is broken on iOS
        self.mutableEnvironment[@"G_MESSAGES_DEBUG"] = @"all";
#endif
        self.mutableEnvironment[@"VK_LOADER_DEBUG"] = @"all";
        self.mutableEnvironment[@"VIRGL_LOG_LEVEL"] = @"debug";
        self.mutableEnvironment[@"MESA_DEBUG"] = @"1";
        self.mutableEnvironment[@"MVK_CONFIG_LOG_LEVEL"] = @"4";
        self.mutableEnvironment[@"MVK_DEBUG"] = @"1";
        self.mutableEnvironment[@"ANGLE_ENABLE_DEBUG_TRACE"] = @"1";
    } else {
        [self.mutableEnvironment removeObjectForKey:@"G_MESSAGES_DEBUG"];
        [self.mutableEnvironment removeObjectForKey:@"VK_LOADER_DEBUG"];
        [self.mutableEnvironment removeObjectForKey:@"VIRGL_LOG_LEVEL"];
        [self.mutableEnvironment removeObjectForKey:@"MESA_DEBUG"];
        [self.mutableEnvironment removeObjectForKey:@"MVK_CONFIG_LOG_LEVEL"];
        [self.mutableEnvironment removeObjectForKey:@"MVK_DEBUG"];
        [self.mutableEnvironment removeObjectForKey:@"ANGLE_ENABLE_DEBUG_TRACE"];
    }
}

- (NSDictionary<NSString *,NSString *> *)environment {
    if (self.extraEnvironment.count == 0) {
        return self.mutableEnvironment;
    }
    NSMutableDictionary<NSString *, NSString *> *environment = [self.mutableEnvironment mutableCopy];
    [environment addEntriesFromDictionary:self.extraEnvironment];
    return environment;
}

- (instancetype)initWithArguments:(NSArray<NSString *> *)arguments architecture:(nonnull NSString *)architecture {
    self = [super initWithArguments:arguments];
    if (self) {
        self.entry = startQemu;
        self.architecture = architecture;
        self.mutableEnvironment = [NSMutableDictionary dictionary];
    }
    return self;
}

- (BOOL)didLoadDylib:(void *)handle {
    _qemu_init = dlsym(handle, "qemu_init");
    _qemu_main_loop = dlsym(handle, "qemu_main_loop");
    _qemu_cleanup = dlsym(handle, "qemu_cleanup");
    return (_qemu_init != NULL) && (_qemu_main_loop != NULL) && (_qemu_cleanup != NULL);
}

- (void)startQemuWithCompletion:(nonnull void (^)(NSError * _Nullable))completion {
    dispatch_group_t group = dispatch_group_create();
    for (NSURL *resourceURL in self.resources) {
        NSData *bookmark = self.remoteBookmarks[resourceURL];
        BOOL securityScoped = YES;
        if (!bookmark) {
            bookmark = [resourceURL bookmarkDataWithOptions:0
                             includingResourceValuesForKeys:nil
                                              relativeToURL:nil
                                                      error:nil];
            securityScoped = NO;
        }
        if (bookmark) {
            dispatch_group_enter(group);
            [self accessDataWithBookmark:bookmark securityScoped:securityScoped completion:^(BOOL success, NSData *bookmark, NSString *path) {
                if (!success) {
                    UTMLog(@"Access QEMU bookmark failed for: %@", path);
                }
                dispatch_group_leave(group);
            }];
        }
    }
    dispatch_group_wait(group, DISPATCH_TIME_FOREVER);
    NSString *name = [NSString stringWithFormat:@"qemu-%@-softmmu", self.architecture];
    [self startProcess:name completion:completion];
}

- (void)stopQemu {
    [self stopProcess];
}

/// Called by superclass
- (void)processHasExited:(NSInteger)exitCode message:(nullable NSString *)message {
    [self.launcherDelegate qemuLauncher:self didExitWithExitCode:exitCode message:message];
}

@end
