/* JUDECCA FIR Native Dynamic Vulkan 1.x Runtime (C99)
 * Zero static link dependency on libvulkan (pure POSIX dlopen/dlsym or Win32 LoadLibraryA).
 * Self-contained Vulkan 1.x ABI definitions; does not require <vulkan/vulkan.h>.
 */

#ifdef _WIN32
#define FIR_VKAPI_PTR __stdcall
#else
#define FIR_VKAPI_PTR
#endif

typedef uint32_t FirVkFlags;
typedef uint32_t FirVkBool32;
typedef uint64_t FirVkDeviceSize;
typedef int32_t  FirVkResult;

typedef struct FirVkInstance_T       *FirVkInstance;
typedef struct FirVkPhysicalDevice_T *FirVkPhysicalDevice;
typedef struct FirVkDevice_T         *FirVkDevice;
typedef uint64_t                      FirVkBuffer;
typedef uint64_t                      FirVkDeviceMemory;

typedef void (FIR_VKAPI_PTR *FirPfnVkVoidFunction)(void);

#define FIR_VK_SUCCESS                       0
#define FIR_VK_ERROR_INCOMPATIBLE_DRIVER    -9

#define FIR_VK_STYPE_APPLICATION_INFO        0U
#define FIR_VK_STYPE_INSTANCE_CREATE_INFO    1U
#define FIR_VK_STYPE_DEVICE_QUEUE_CREATE_INFO 2U
#define FIR_VK_STYPE_DEVICE_CREATE_INFO      3U
#define FIR_VK_STYPE_MEMORY_ALLOCATE_INFO    5U
#define FIR_VK_STYPE_BUFFER_CREATE_INFO      12U

#define FIR_VK_PHYS_DEV_TYPE_OTHER           0U
#define FIR_VK_PHYS_DEV_TYPE_INTEGRATED_GPU  1U
#define FIR_VK_PHYS_DEV_TYPE_DISCRETE_GPU    2U
#define FIR_VK_PHYS_DEV_TYPE_VIRTUAL_GPU     3U
#define FIR_VK_PHYS_DEV_TYPE_CPU             4U

#define FIR_VK_QUEUE_GRAPHICS_BIT            0x00000001U
#define FIR_VK_SHARING_MODE_EXCLUSIVE        0U

#define FIR_VK_BUFFER_USAGE_TRANSFER_DST_BIT  0x00000002U
#define FIR_VK_BUFFER_USAGE_VERTEX_BUFFER_BIT 0x00000080U

#define FIR_VK_MEM_PROP_DEVICE_LOCAL_BIT     0x00000001U
#define FIR_VK_MEM_PROP_HOST_VISIBLE_BIT     0x00000002U
#define FIR_VK_MEM_PROP_HOST_COHERENT_BIT    0x00000004U

#define FIR_VK_MAKE_VERSION(maj, min, pat) \
    ((((uint32_t)(maj)) << 22) | (((uint32_t)(min)) << 12) | ((uint32_t)(pat)))
#define FIR_VK_VER_MAJOR(v) (((uint32_t)(v) >> 22) & 0x7FU)
#define FIR_VK_VER_MINOR(v) (((uint32_t)(v) >> 12) & 0x3FFU)
#define FIR_VK_VER_PATCH(v) ((uint32_t)(v) & 0xFFFU)

typedef struct FirVkApplicationInfo {
    uint32_t    sType;
    const void *pNext;
    const char *pApplicationName;
    uint32_t    applicationVersion;
    const char *pEngineName;
    uint32_t    engineVersion;
    uint32_t    apiVersion;
} FirVkApplicationInfo;

typedef struct FirVkInstanceCreateInfo {
    uint32_t                    sType;
    const void                 *pNext;
    FirVkFlags                  flags;
    const FirVkApplicationInfo *pApplicationInfo;
    uint32_t                    enabledLayerCount;
    const char *const          *ppEnabledLayerNames;
    uint32_t                    enabledExtensionCount;
    const char *const          *ppEnabledExtensionNames;
} FirVkInstanceCreateInfo;

typedef struct FirVkPhysicalDeviceProperties {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char     deviceName[256];
    uint8_t  pipelineCacheUUID[16];
    uint64_t _limits_and_sparse_pad[128];
} FirVkPhysicalDeviceProperties;

typedef struct FirVkExtent3D {
    uint32_t width;
    uint32_t height;
    uint32_t depth;
} FirVkExtent3D;

typedef struct FirVkQueueFamilyProperties {
    FirVkFlags    queueFlags;
    uint32_t      queueCount;
    uint32_t      timestampValidBits;
    FirVkExtent3D minImageTransferGranularity;
} FirVkQueueFamilyProperties;

typedef struct FirVkMemoryType {
    FirVkFlags propertyFlags;
    uint32_t   heapIndex;
} FirVkMemoryType;

typedef struct FirVkMemoryHeap {
    FirVkDeviceSize size;
    FirVkFlags      flags;
} FirVkMemoryHeap;

typedef struct FirVkPhysicalDeviceMemoryProperties {
    uint32_t        memoryTypeCount;
    FirVkMemoryType memoryTypes[32];
    uint32_t        memoryHeapCount;
    FirVkMemoryHeap memoryHeaps[16];
} FirVkPhysicalDeviceMemoryProperties;

typedef struct FirVkDeviceQueueCreateInfo {
    uint32_t     sType;
    const void  *pNext;
    FirVkFlags   flags;
    uint32_t     queueFamilyIndex;
    uint32_t     queueCount;
    const float *pQueuePriorities;
} FirVkDeviceQueueCreateInfo;

typedef struct FirVkDeviceCreateInfo {
    uint32_t                          sType;
    const void                       *pNext;
    FirVkFlags                        flags;
    uint32_t                          queueCreateInfoCount;
    const FirVkDeviceQueueCreateInfo *pQueueCreateInfos;
    uint32_t                          enabledLayerCount;
    const char *const                *ppEnabledLayerNames;
    uint32_t                          enabledExtensionCount;
    const char *const                *ppEnabledExtensionNames;
    const void                       *pEnabledFeatures;
} FirVkDeviceCreateInfo;

typedef struct FirVkBufferCreateInfo {
    uint32_t        sType;
    const void     *pNext;
    FirVkFlags      flags;
    FirVkDeviceSize size;
    FirVkFlags      usage;
    uint32_t        sharingMode;
    uint32_t        queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
} FirVkBufferCreateInfo;

typedef struct FirVkMemoryRequirements {
    FirVkDeviceSize size;
    FirVkDeviceSize alignment;
    uint32_t        memoryTypeBits;
} FirVkMemoryRequirements;

typedef struct FirVkMemoryAllocateInfo {
    uint32_t        sType;
    const void     *pNext;
    FirVkDeviceSize allocationSize;
    uint32_t        memoryTypeIndex;
} FirVkMemoryAllocateInfo;

typedef FirPfnVkVoidFunction (FIR_VKAPI_PTR *FirPfnVkGetInstanceProcAddr)(
    FirVkInstance instance, const char *pName);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateInstance)(
    const FirVkInstanceCreateInfo *pCreateInfo, const void *pAllocator,
    FirVkInstance *pInstance);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyInstance)(
    FirVkInstance instance, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkEnumeratePhysicalDevices)(
    FirVkInstance instance, uint32_t *pPhysicalDeviceCount,
    FirVkPhysicalDevice *pPhysicalDevices);
typedef void (FIR_VKAPI_PTR *FirPfnVkGetPhysicalDeviceProperties)(
    FirVkPhysicalDevice physicalDevice,
    FirVkPhysicalDeviceProperties *pProperties);
typedef void (FIR_VKAPI_PTR *FirPfnVkGetPhysicalDeviceQueueFamilyProperties)(
    FirVkPhysicalDevice physicalDevice, uint32_t *pQueueFamilyPropertyCount,
    FirVkQueueFamilyProperties *pQueueFamilyProperties);
typedef void (FIR_VKAPI_PTR *FirPfnVkGetPhysicalDeviceMemoryProperties)(
    FirVkPhysicalDevice physicalDevice,
    FirVkPhysicalDeviceMemoryProperties *pMemoryProperties);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateDevice)(
    FirVkPhysicalDevice physicalDevice,
    const FirVkDeviceCreateInfo *pCreateInfo, const void *pAllocator,
    FirVkDevice *pDevice);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyDevice)(
    FirVkDevice device, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateBuffer)(
    FirVkDevice device, const FirVkBufferCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkBuffer *pBuffer);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyBuffer)(
    FirVkDevice device, FirVkBuffer buffer, const void *pAllocator);
typedef void (FIR_VKAPI_PTR *FirPfnVkGetBufferMemoryRequirements)(
    FirVkDevice device, FirVkBuffer buffer,
    FirVkMemoryRequirements *pMemoryRequirements);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkAllocateMemory)(
    FirVkDevice device, const FirVkMemoryAllocateInfo *pAllocateInfo,
    const void *pAllocator, FirVkDeviceMemory *pMemory);
typedef void (FIR_VKAPI_PTR *FirPfnVkFreeMemory)(
    FirVkDevice device, FirVkDeviceMemory memory, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkBindBufferMemory)(
    FirVkDevice device, FirVkBuffer buffer, FirVkDeviceMemory memory,
    FirVkDeviceSize memoryOffset);

#define FIR_VK_MAX_BUFS 256

typedef struct FirVkBufSlot {
    int               used;
    FirVkBuffer       buffer;
    FirVkDeviceMemory memory;
    FirVkDeviceSize   size;
} FirVkBufSlot;

typedef struct FirVkState {
    int                                            initialized;
    void                                          *lib;
    FirVkInstance                                  instance;
    FirVkPhysicalDevice                            phys_dev;
    FirVkDevice                                    device;
    uint32_t                                       device_count;
    uint32_t                                       graphics_qf;
    FirVkPhysicalDeviceProperties                  props;
    FirVkPhysicalDeviceMemoryProperties            mem_props;
    FirPfnVkGetInstanceProcAddr                    vkGetInstanceProcAddr;
    FirPfnVkCreateInstance                         vkCreateInstance;
    FirPfnVkDestroyInstance                        vkDestroyInstance;
    FirPfnVkEnumeratePhysicalDevices               vkEnumeratePhysicalDevices;
    FirPfnVkGetPhysicalDeviceProperties            vkGetPhysicalDeviceProperties;
    FirPfnVkGetPhysicalDeviceQueueFamilyProperties vkGetPhysicalDeviceQueueFamilyProperties;
    FirPfnVkGetPhysicalDeviceMemoryProperties      vkGetPhysicalDeviceMemoryProperties;
    FirPfnVkCreateDevice                           vkCreateDevice;
    FirPfnVkDestroyDevice                          vkDestroyDevice;
    FirPfnVkCreateBuffer                           vkCreateBuffer;
    FirPfnVkDestroyBuffer                          vkDestroyBuffer;
    FirPfnVkGetBufferMemoryRequirements            vkGetBufferMemoryRequirements;
    FirPfnVkAllocateMemory                         vkAllocateMemory;
    FirPfnVkFreeMemory                             vkFreeMemory;
    FirPfnVkBindBufferMemory                       vkBindBufferMemory;
    FirVkBufSlot                                   bufs[FIR_VK_MAX_BUFS];
} FirVkState;

static FirVkState g_fir_vk;

static void fir_vk_close_lib(void *lib) {
    if (!lib) return;
#ifdef _WIN32
    FreeLibrary((HMODULE)lib);
#else
    dlclose(lib);
#endif
}

static void fir_vk_cleanup_partial(void) {
    if (g_fir_vk.device && g_fir_vk.vkDestroyDevice) {
        if (g_fir_vk.vkDestroyBuffer && g_fir_vk.vkFreeMemory) {
            for (int i = 0; i < FIR_VK_MAX_BUFS; i++) {
                if (g_fir_vk.bufs[i].used) {
                    if (g_fir_vk.bufs[i].buffer) {
                        g_fir_vk.vkDestroyBuffer(g_fir_vk.device, g_fir_vk.bufs[i].buffer, NULL);
                    }
                    if (g_fir_vk.bufs[i].memory) {
                        g_fir_vk.vkFreeMemory(g_fir_vk.device, g_fir_vk.bufs[i].memory, NULL);
                    }
                }
            }
        }
        g_fir_vk.vkDestroyDevice(g_fir_vk.device, NULL);
    }
    if (g_fir_vk.instance && g_fir_vk.vkDestroyInstance) {
        g_fir_vk.vkDestroyInstance(g_fir_vk.instance, NULL);
    }
    if (g_fir_vk.lib) {
        fir_vk_close_lib(g_fir_vk.lib);
    }
    memset(&g_fir_vk, 0, sizeof(g_fir_vk));
}

static int fir_vk_score_device_type(uint32_t dev_type) {
    switch (dev_type) {
        case FIR_VK_PHYS_DEV_TYPE_DISCRETE_GPU:   return 400;
        case FIR_VK_PHYS_DEV_TYPE_INTEGRATED_GPU: return 300;
        case FIR_VK_PHYS_DEV_TYPE_VIRTUAL_GPU:    return 200;
        case FIR_VK_PHYS_DEV_TYPE_CPU:            return 100;
        default:                                  return 50;
    }
}

uint64_t fir_vk_init(void) {
    if (g_fir_vk.initialized) return 1ULL;
    memset(&g_fir_vk, 0, sizeof(g_fir_vk));

#ifdef _WIN32
    void *lib = (void *)LoadLibraryA("vulkan-1.dll");
#else
    void *lib = dlopen("libvulkan.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        lib = dlopen("libvulkan.so", RTLD_LAZY | RTLD_LOCAL);
    }
#endif
    if (!lib) return 0ULL;
    g_fir_vk.lib = lib;

#ifdef _WIN32
    FARPROC raw_gipa = GetProcAddress((HMODULE)lib, "vkGetInstanceProcAddr");
    if (!raw_gipa) { fir_vk_cleanup_partial(); return 0ULL; }
    memcpy(&g_fir_vk.vkGetInstanceProcAddr, &raw_gipa, sizeof(g_fir_vk.vkGetInstanceProcAddr));
#else
    void *raw_gipa = dlsym(lib, "vkGetInstanceProcAddr");
    if (!raw_gipa) { fir_vk_cleanup_partial(); return 0ULL; }
    memcpy(&g_fir_vk.vkGetInstanceProcAddr, &raw_gipa, sizeof(g_fir_vk.vkGetInstanceProcAddr));
#endif

    {
        FirPfnVkVoidFunction raw_ci = g_fir_vk.vkGetInstanceProcAddr(NULL, "vkCreateInstance");
        if (!raw_ci) { fir_vk_cleanup_partial(); return 0ULL; }
        memcpy(&g_fir_vk.vkCreateInstance, &raw_ci, sizeof(g_fir_vk.vkCreateInstance));
    }

    FirVkApplicationInfo app_info;
    memset(&app_info, 0, sizeof(app_info));
    app_info.sType = FIR_VK_STYPE_APPLICATION_INFO;
    app_info.pApplicationName = "JudeccaFIR";
    app_info.applicationVersion = FIR_VK_MAKE_VERSION(1, 0, 0);
    app_info.pEngineName = "JudeccaFIR";
    app_info.engineVersion = FIR_VK_MAKE_VERSION(1, 0, 0);
    app_info.apiVersion = FIR_VK_MAKE_VERSION(1, 1, 0);

    FirVkInstanceCreateInfo inst_ci;
    memset(&inst_ci, 0, sizeof(inst_ci));
    inst_ci.sType = FIR_VK_STYPE_INSTANCE_CREATE_INFO;
    inst_ci.pApplicationInfo = &app_info;

    FirVkResult res = g_fir_vk.vkCreateInstance(&inst_ci, NULL, &g_fir_vk.instance);
    if (res == FIR_VK_ERROR_INCOMPATIBLE_DRIVER) {
        app_info.apiVersion = FIR_VK_MAKE_VERSION(1, 0, 0);
        res = g_fir_vk.vkCreateInstance(&inst_ci, NULL, &g_fir_vk.instance);
    }
    if (res != FIR_VK_SUCCESS || !g_fir_vk.instance) {
        fir_vk_cleanup_partial();
        return 0ULL;
    }

#define FIR_VK_LOAD_FN(field, name) do { \
    FirPfnVkVoidFunction _p = g_fir_vk.vkGetInstanceProcAddr(g_fir_vk.instance, (name)); \
    if (!_p) { fir_vk_cleanup_partial(); return 0ULL; } \
    memcpy(&g_fir_vk.field, &_p, sizeof(g_fir_vk.field)); \
} while (0)

    FIR_VK_LOAD_FN(vkDestroyInstance, "vkDestroyInstance");
    FIR_VK_LOAD_FN(vkEnumeratePhysicalDevices, "vkEnumeratePhysicalDevices");
    FIR_VK_LOAD_FN(vkGetPhysicalDeviceProperties, "vkGetPhysicalDeviceProperties");
    FIR_VK_LOAD_FN(vkGetPhysicalDeviceQueueFamilyProperties, "vkGetPhysicalDeviceQueueFamilyProperties");
    FIR_VK_LOAD_FN(vkGetPhysicalDeviceMemoryProperties, "vkGetPhysicalDeviceMemoryProperties");
    FIR_VK_LOAD_FN(vkCreateDevice, "vkCreateDevice");
    FIR_VK_LOAD_FN(vkDestroyDevice, "vkDestroyDevice");
    FIR_VK_LOAD_FN(vkCreateBuffer, "vkCreateBuffer");
    FIR_VK_LOAD_FN(vkDestroyBuffer, "vkDestroyBuffer");
    FIR_VK_LOAD_FN(vkGetBufferMemoryRequirements, "vkGetBufferMemoryRequirements");
    FIR_VK_LOAD_FN(vkAllocateMemory, "vkAllocateMemory");
    FIR_VK_LOAD_FN(vkFreeMemory, "vkFreeMemory");
    FIR_VK_LOAD_FN(vkBindBufferMemory, "vkBindBufferMemory");

#undef FIR_VK_LOAD_FN

    uint32_t dev_count = 0;
    res = g_fir_vk.vkEnumeratePhysicalDevices(g_fir_vk.instance, &dev_count, NULL);
    if (res != FIR_VK_SUCCESS || dev_count == 0) {
        fir_vk_cleanup_partial();
        return 0ULL;
    }
    g_fir_vk.device_count = dev_count;

    uint32_t fetch_count = dev_count > 64U ? 64U : dev_count;
    FirVkPhysicalDevice devs[64];
    res = g_fir_vk.vkEnumeratePhysicalDevices(g_fir_vk.instance, &fetch_count, devs);
    if (res != FIR_VK_SUCCESS || fetch_count == 0) {
        fir_vk_cleanup_partial();
        return 0ULL;
    }

    int best_score = -1;
    uint32_t best_idx = 0;
    FirVkPhysicalDeviceProperties best_props;
    memset(&best_props, 0, sizeof(best_props));

    for (uint32_t i = 0; i < fetch_count; i++) {
        FirVkPhysicalDeviceProperties p;
        memset(&p, 0, sizeof(p));
        g_fir_vk.vkGetPhysicalDeviceProperties(devs[i], &p);
        int sc = fir_vk_score_device_type(p.deviceType);
        if (sc > best_score) {
            best_score = sc;
            best_idx = i;
            best_props = p;
        }
    }

    g_fir_vk.phys_dev = devs[best_idx];
    g_fir_vk.props = best_props;
    g_fir_vk.props.deviceName[255] = '\0';

    uint32_t qf_count = 0;
    g_fir_vk.vkGetPhysicalDeviceQueueFamilyProperties(g_fir_vk.phys_dev, &qf_count, NULL);
    if (qf_count == 0) {
        fir_vk_cleanup_partial();
        return 0ULL;
    }
    uint32_t qf_fetch = qf_count > 64U ? 64U : qf_count;
    FirVkQueueFamilyProperties qfs[64];
    g_fir_vk.vkGetPhysicalDeviceQueueFamilyProperties(g_fir_vk.phys_dev, &qf_fetch, qfs);

    uint32_t chosen_qf = 0;
    int found_gfx = 0;
    for (uint32_t i = 0; i < qf_fetch; i++) {
        if (qfs[i].queueCount > 0 && (qfs[i].queueFlags & FIR_VK_QUEUE_GRAPHICS_BIT)) {
            chosen_qf = i;
            found_gfx = 1;
            break;
        }
    }
    if (!found_gfx) {
        for (uint32_t i = 0; i < qf_fetch; i++) {
            if (qfs[i].queueCount > 0) {
                chosen_qf = i;
                break;
            }
        }
    }
    g_fir_vk.graphics_qf = chosen_qf;

    g_fir_vk.vkGetPhysicalDeviceMemoryProperties(g_fir_vk.phys_dev, &g_fir_vk.mem_props);

    float queue_prio = 1.0f;
    FirVkDeviceQueueCreateInfo q_ci;
    memset(&q_ci, 0, sizeof(q_ci));
    q_ci.sType = FIR_VK_STYPE_DEVICE_QUEUE_CREATE_INFO;
    q_ci.queueFamilyIndex = g_fir_vk.graphics_qf;
    q_ci.queueCount = 1;
    q_ci.pQueuePriorities = &queue_prio;

    FirVkDeviceCreateInfo dev_ci;
    memset(&dev_ci, 0, sizeof(dev_ci));
    dev_ci.sType = FIR_VK_STYPE_DEVICE_CREATE_INFO;
    dev_ci.queueCreateInfoCount = 1;
    dev_ci.pQueueCreateInfos = &q_ci;

    res = g_fir_vk.vkCreateDevice(g_fir_vk.phys_dev, &dev_ci, NULL, &g_fir_vk.device);
    if (res != FIR_VK_SUCCESS || !g_fir_vk.device) {
        fir_vk_cleanup_partial();
        return 0ULL;
    }

    g_fir_vk.initialized = 1;
    return 1ULL;
}

uint64_t fir_vk_device_count(void) {
    if (!g_fir_vk.initialized) return 0ULL;
    return (uint64_t)g_fir_vk.device_count;
}

uint64_t fir_vk_device_vendor(void) {
    if (!g_fir_vk.initialized) return 0ULL;
    return (uint64_t)g_fir_vk.props.vendorID;
}

uint64_t fir_vk_device_api_ver(void) {
    if (!g_fir_vk.initialized) return 0ULL;
    uint32_t maj = FIR_VK_VER_MAJOR(g_fir_vk.props.apiVersion);
    uint32_t min = FIR_VK_VER_MINOR(g_fir_vk.props.apiVersion);
    return (uint64_t)(maj * 100U + min);
}

static int fir_vk_find_mem_type(uint32_t type_bits, FirVkFlags required) {
    uint32_t n = g_fir_vk.mem_props.memoryTypeCount;
    if (n > 32U) n = 32U;
    for (uint32_t i = 0; i < n; i++) {
        if ((type_bits & (1U << i)) &&
            (g_fir_vk.mem_props.memoryTypes[i].propertyFlags & required) == required) {
            return (int)i;
        }
    }
    return -1;
}

uint64_t fir_vk_alloc_buf(uint64_t size_bytes) {
    if (!g_fir_vk.initialized || size_bytes == 0ULL) return 0ULL;

    int slot = -1;
    for (int i = 0; i < FIR_VK_MAX_BUFS; i++) {
        if (!g_fir_vk.bufs[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) return 0ULL;

    FirVkBufferCreateInfo bci;
    memset(&bci, 0, sizeof(bci));
    bci.sType = FIR_VK_STYPE_BUFFER_CREATE_INFO;
    bci.size = (FirVkDeviceSize)size_bytes;
    bci.usage = FIR_VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | FIR_VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    bci.sharingMode = FIR_VK_SHARING_MODE_EXCLUSIVE;

    FirVkBuffer buf = 0;
    if (g_fir_vk.vkCreateBuffer(g_fir_vk.device, &bci, NULL, &buf) != FIR_VK_SUCCESS || !buf) {
        return 0ULL;
    }

    FirVkMemoryRequirements req;
    memset(&req, 0, sizeof(req));
    g_fir_vk.vkGetBufferMemoryRequirements(g_fir_vk.device, buf, &req);

    int mem_idx = fir_vk_find_mem_type(
        req.memoryTypeBits,
        FIR_VK_MEM_PROP_HOST_VISIBLE_BIT | FIR_VK_MEM_PROP_HOST_COHERENT_BIT);
    if (mem_idx < 0) {
        mem_idx = fir_vk_find_mem_type(req.memoryTypeBits, FIR_VK_MEM_PROP_HOST_VISIBLE_BIT);
    }
    if (mem_idx < 0) {
        mem_idx = fir_vk_find_mem_type(req.memoryTypeBits, FIR_VK_MEM_PROP_DEVICE_LOCAL_BIT);
    }
    if (mem_idx < 0) {
        mem_idx = fir_vk_find_mem_type(req.memoryTypeBits, 0U);
    }
    if (mem_idx < 0) {
        g_fir_vk.vkDestroyBuffer(g_fir_vk.device, buf, NULL);
        return 0ULL;
    }

    FirVkMemoryAllocateInfo mai;
    memset(&mai, 0, sizeof(mai));
    mai.sType = FIR_VK_STYPE_MEMORY_ALLOCATE_INFO;
    mai.allocationSize = req.size;
    mai.memoryTypeIndex = (uint32_t)mem_idx;

    FirVkDeviceMemory mem = 0;
    if (g_fir_vk.vkAllocateMemory(g_fir_vk.device, &mai, NULL, &mem) != FIR_VK_SUCCESS || !mem) {
        g_fir_vk.vkDestroyBuffer(g_fir_vk.device, buf, NULL);
        return 0ULL;
    }

    if (g_fir_vk.vkBindBufferMemory(g_fir_vk.device, buf, mem, 0) != FIR_VK_SUCCESS) {
        g_fir_vk.vkFreeMemory(g_fir_vk.device, mem, NULL);
        g_fir_vk.vkDestroyBuffer(g_fir_vk.device, buf, NULL);
        return 0ULL;
    }

    g_fir_vk.bufs[slot].used = 1;
    g_fir_vk.bufs[slot].buffer = buf;
    g_fir_vk.bufs[slot].memory = mem;
    g_fir_vk.bufs[slot].size = (FirVkDeviceSize)size_bytes;
    return (uint64_t)(slot + 1);
}

uint64_t fir_vk_free_buf(uint64_t handle) {
    if (!g_fir_vk.initialized || handle == 0ULL || handle > (uint64_t)FIR_VK_MAX_BUFS) {
        return 0ULL;
    }
    int idx = (int)(handle - 1ULL);
    if (!g_fir_vk.bufs[idx].used) return 0ULL;

    if (g_fir_vk.bufs[idx].buffer) {
        g_fir_vk.vkDestroyBuffer(g_fir_vk.device, g_fir_vk.bufs[idx].buffer, NULL);
    }
    if (g_fir_vk.bufs[idx].memory) {
        g_fir_vk.vkFreeMemory(g_fir_vk.device, g_fir_vk.bufs[idx].memory, NULL);
    }
    memset(&g_fir_vk.bufs[idx], 0, sizeof(g_fir_vk.bufs[idx]));
    return 1ULL;
}

uint64_t fir_vk_print_info(void) {
    if (!g_fir_vk.initialized) {
        printf("[Vulkan] GPU: none (libvulkan.so.1 or Vulkan ICD unavailable)\n");
        fflush(stdout);
        return 1ULL;
    }
    uint32_t maj = FIR_VK_VER_MAJOR(g_fir_vk.props.apiVersion);
    uint32_t min = FIR_VK_VER_MINOR(g_fir_vk.props.apiVersion);
    uint32_t pat = FIR_VK_VER_PATCH(g_fir_vk.props.apiVersion);
    printf("[Vulkan] GPU: %s (vendor=0x%04X, Vulkan %u.%u.%u, devices=%u)\n",
           g_fir_vk.props.deviceName,
           (unsigned)g_fir_vk.props.vendorID,
           (unsigned)maj,
           (unsigned)min,
           (unsigned)pat,
           (unsigned)g_fir_vk.device_count);
    fflush(stdout);
    return 1ULL;
}

uint64_t fir_vk_shutdown(void) {
    fir_vk_cleanup_partial();
    return 1ULL;
}
