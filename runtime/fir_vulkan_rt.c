/* JUDECCA FIR Native Dynamic Vulkan 1.x Runtime (C99)
 * Zero static link dependency on libvulkan (pure POSIX dlopen/dlsym or Win32 LoadLibraryA).
 * Self-contained Vulkan 1.x ABI definitions; does not require <vulkan/vulkan.h>.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <setjmp.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#define FIR_VKAPI_PTR __stdcall
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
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

/* =========================================================================
 * JUDECCA Native Dynamic Vulkan 1.x 3D Swapchain & Graphics Pipeline (vk3d_*)
 * Zero static link dependency on libvulkan or libSDL2 (pure dlopen/dlsym).
 * ========================================================================= */

typedef struct FirVkQueue_T         *FirVkQueue;
typedef struct FirVkCommandBuffer_T *FirVkCommandBuffer;

typedef uint64_t FirVkSurfaceKHR;
typedef uint64_t FirVkSwapchainKHR;
typedef uint64_t FirVkImage;
typedef uint64_t FirVkImageView;
typedef uint64_t FirVkRenderPass;
typedef uint64_t FirVkFramebuffer;
typedef uint64_t FirVkShaderModule;
typedef uint64_t FirVkPipelineLayout;
typedef uint64_t FirVkPipeline;
typedef uint64_t FirVkPipelineCache;
typedef uint64_t FirVkCommandPool;
typedef uint64_t FirVkSemaphore;
typedef uint64_t FirVkFence;
typedef uint64_t FirVkSampler;
typedef uint64_t FirVkDescriptorSetLayout;
typedef uint64_t FirVkDescriptorPool;
typedef uint64_t FirVkDescriptorSet;

/* Vulkan 1.x sType constants */
#define FIR_VK_STYPE_SUBMIT_INFO                             4U
#define FIR_VK_STYPE_IMAGE_CREATE_INFO                       14U
#define FIR_VK_STYPE_IMAGE_VIEW_CREATE_INFO                  15U
#define FIR_VK_STYPE_SHADER_MODULE_CREATE_INFO               16U
#define FIR_VK_STYPE_PIPELINE_SHADER_STAGE_CREATE_INFO       18U
#define FIR_VK_STYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO 19U
#define FIR_VK_STYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO 20U
#define FIR_VK_STYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO     22U
#define FIR_VK_STYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO 23U
#define FIR_VK_STYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO  24U
#define FIR_VK_STYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO 25U
#define FIR_VK_STYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO  26U
#define FIR_VK_STYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO      27U
#define FIR_VK_STYPE_GRAPHICS_PIPELINE_CREATE_INFO           28U
#define FIR_VK_STYPE_PIPELINE_LAYOUT_CREATE_INFO             30U
#define FIR_VK_STYPE_SAMPLER_CREATE_INFO                     31U
#define FIR_VK_STYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO       32U
#define FIR_VK_STYPE_DESCRIPTOR_POOL_CREATE_INFO             33U
#define FIR_VK_STYPE_DESCRIPTOR_SET_ALLOCATE_INFO            34U
#define FIR_VK_STYPE_WRITE_DESCRIPTOR_SET                    35U
#define FIR_VK_STYPE_FRAMEBUFFER_CREATE_INFO                 37U
#define FIR_VK_STYPE_RENDER_PASS_CREATE_INFO                 38U
#define FIR_VK_STYPE_COMMAND_POOL_CREATE_INFO                39U
#define FIR_VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO            40U
#define FIR_VK_STYPE_COMMAND_BUFFER_BEGIN_INFO               42U
#define FIR_VK_STYPE_RENDER_PASS_BEGIN_INFO                  43U
#define FIR_VK_STYPE_IMAGE_MEMORY_BARRIER                    45U
#define FIR_VK_STYPE_FENCE_CREATE_INFO                       8U
#define FIR_VK_STYPE_SEMAPHORE_CREATE_INFO                   9U
#define FIR_VK_STYPE_SWAPCHAIN_CREATE_INFO_KHR               1000001000U
#define FIR_VK_STYPE_PRESENT_INFO_KHR                        1000001001U

/* Vulkan 1.x format / layout / usage / pipeline constants */
#define FIR_VK_FORMAT_R8G8B8A8_UNORM                         37U
#define FIR_VK_FORMAT_R8G8B8A8_SRGB                          43U
#define FIR_VK_FORMAT_B8G8R8A8_UNORM                         44U
#define FIR_VK_FORMAT_B8G8R8A8_SRGB                          50U
#define FIR_VK_FORMAT_R32G32_SFLOAT                          103U
#define FIR_VK_FORMAT_R32G32B32_SFLOAT                       106U
#define FIR_VK_FORMAT_D16_UNORM                              124U
#define FIR_VK_FORMAT_D32_SFLOAT                             126U

#define FIR_VK_BUFFER_USAGE_TRANSFER_SRC_BIT                 0x00000001U

#define FIR_VK_IMAGE_TYPE_2D                                 1U
#define FIR_VK_IMAGE_VIEW_TYPE_2D                            1U
#define FIR_VK_IMAGE_TILING_OPTIMAL                          0U
#define FIR_VK_IMAGE_USAGE_TRANSFER_SRC_BIT                  0x00000001U
#define FIR_VK_IMAGE_USAGE_TRANSFER_DST_BIT                  0x00000002U
#define FIR_VK_IMAGE_USAGE_SAMPLED_BIT                       0x00000004U
#define FIR_VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT              0x00000010U
#define FIR_VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT      0x00000020U
#define FIR_VK_IMAGE_ASPECT_COLOR_BIT                        0x00000001U
#define FIR_VK_IMAGE_ASPECT_DEPTH_BIT                        0x00000002U

#define FIR_VK_IMAGE_LAYOUT_UNDEFINED                        0U
#define FIR_VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL         2U
#define FIR_VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL 3U
#define FIR_VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL         5U
#define FIR_VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL             6U
#define FIR_VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL             7U
#define FIR_VK_IMAGE_LAYOUT_PRESENT_SRC_KHR                  1000001002U

#define FIR_VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER        1U
#define FIR_VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT 0x00000001U
#define FIR_VK_FILTER_LINEAR                                 1U
#define FIR_VK_SAMPLER_MIPMAP_MODE_LINEAR                    1U
#define FIR_VK_SAMPLER_ADDRESS_MODE_REPEAT                   0U
#define FIR_VK_BORDER_COLOR_INT_OPAQUE_BLACK                 3U
#define FIR_VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT      0x00000001U

#define FIR_VK_BLEND_FACTOR_ZERO                             0U
#define FIR_VK_BLEND_FACTOR_ONE                              1U
#define FIR_VK_BLEND_FACTOR_SRC_ALPHA                        6U
#define FIR_VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA              7U
#define FIR_VK_BLEND_FACTOR_CONSTANT_ALPHA                   12U
#define FIR_VK_BLEND_FACTOR_ONE_MINUS_CONSTANT_ALPHA         13U
#define FIR_VK_BLEND_OP_ADD                                  0U

#define FIR_VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT   0x00000200U
#define FIR_VK_SAMPLE_COUNT_1_BIT                            0x00000001U
#define FIR_VK_ATTACHMENT_LOAD_OP_CLEAR                      1U
#define FIR_VK_ATTACHMENT_LOAD_OP_DONT_CARE                  2U
#define FIR_VK_ATTACHMENT_STORE_OP_STORE                     0U
#define FIR_VK_ATTACHMENT_STORE_OP_DONT_CARE                 1U

#define FIR_VK_PIPELINE_BIND_POINT_GRAPHICS                  0U
#define FIR_VK_SUBPASS_CONTENTS_INLINE                       0U
#define FIR_VK_SUBPASS_EXTERNAL                              (~0U)

#define FIR_VK_SHADER_STAGE_VERTEX_BIT                       0x00000001U
#define FIR_VK_SHADER_STAGE_FRAGMENT_BIT                     0x00000010U
#define FIR_VK_VERTEX_INPUT_RATE_VERTEX                      0U
#define FIR_VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST              3U
#define FIR_VK_POLYGON_MODE_FILL                             0U
#define FIR_VK_CULL_MODE_NONE                                0U
#define FIR_VK_FRONT_FACE_COUNTER_CLOCKWISE                  0U
#define FIR_VK_COMPARE_OP_LESS                               1U
#define FIR_VK_DYNAMIC_STATE_VIEWPORT                        0U
#define FIR_VK_DYNAMIC_STATE_SCISSOR                         1U
#define FIR_VK_DYNAMIC_STATE_BLEND_CONSTANTS                 5U

#define FIR_VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR                0x00000001U
#define FIR_VK_PRESENT_MODE_FIFO_KHR                         2U
#define FIR_VK_SHARING_MODE_CONCURRENT                       1U
#define FIR_VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT  0x00000002U
#define FIR_VK_COMMAND_BUFFER_LEVEL_PRIMARY                  0U
#define FIR_VK_FENCE_CREATE_SIGNALED_BIT                     0x00000001U
#define FIR_VK_QUEUE_FAMILY_IGNORED                          (~0U)

#define FIR_VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT                0x00000001U
#define FIR_VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT            0x00000080U
#define FIR_VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT       0x00000100U
#define FIR_VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT    0x00000400U
#define FIR_VK_PIPELINE_STAGE_TRANSFER_BIT                   0x00001000U
#define FIR_VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT             0x00002000U

#define FIR_VK_ACCESS_SHADER_READ_BIT                        0x00000020U
#define FIR_VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT             0x00000100U
#define FIR_VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT     0x00000400U
#define FIR_VK_ACCESS_TRANSFER_READ_BIT                      0x00000800U
#define FIR_VK_ACCESS_TRANSFER_WRITE_BIT                     0x00001000U
#define FIR_VK_ACCESS_MEMORY_READ_BIT                        0x00008000U

#define FIR_VK_SUBOPTIMAL_KHR                                1000001003
#define FIR_VK_ERROR_OUT_OF_DATE_KHR                         (-1000001004)

/* SDL2 constants for dynamic Vulkan windowing */
#define FIR_VK3D_SDL_INIT_VIDEO                              0x00000020U
#define FIR_VK3D_SDL_WINPOS_CENTERED                         0x2FFF0000
#define FIR_VK3D_SDL_WINDOW_SHOWN                            0x00000004U
#define FIR_VK3D_SDL_WINDOW_RESIZABLE                        0x00000020U
#define FIR_VK3D_SDL_WINDOW_VULKAN                           0x10000000U

/* Vulkan 1.x struct definitions (ABI-matched to vulkan_core.h) */
typedef struct FirVkExtent2D {
    uint32_t width;
    uint32_t height;
} FirVkExtent2D;

typedef struct FirVkOffset2D {
    int32_t x;
    int32_t y;
} FirVkOffset2D;

typedef struct FirVkOffset3D {
    int32_t x;
    int32_t y;
    int32_t z;
} FirVkOffset3D;

typedef struct FirVkRect2D {
    FirVkOffset2D offset;
    FirVkExtent2D extent;
} FirVkRect2D;

typedef struct FirVkViewport {
    float x;
    float y;
    float width;
    float height;
    float minDepth;
    float maxDepth;
} FirVkViewport;

typedef struct FirVkFormatProperties {
    FirVkFlags linearTilingFeatures;
    FirVkFlags optimalTilingFeatures;
    FirVkFlags bufferFeatures;
} FirVkFormatProperties;

typedef struct FirVkSurfaceCapabilitiesKHR {
    uint32_t      minImageCount;
    uint32_t      maxImageCount;
    FirVkExtent2D currentExtent;
    FirVkExtent2D minImageExtent;
    FirVkExtent2D maxImageExtent;
    uint32_t      maxImageArrayLayers;
    FirVkFlags    supportedTransforms;
    uint32_t      currentTransform;
    FirVkFlags    supportedCompositeAlpha;
    FirVkFlags    supportedUsageFlags;
} FirVkSurfaceCapabilitiesKHR;

typedef struct FirVkSurfaceFormatKHR {
    uint32_t format;
    uint32_t colorSpace;
} FirVkSurfaceFormatKHR;

typedef struct FirVkSwapchainCreateInfoKHR {
    uint32_t          sType;
    const void       *pNext;
    FirVkFlags        flags;
    FirVkSurfaceKHR   surface;
    uint32_t          minImageCount;
    uint32_t          imageFormat;
    uint32_t          imageColorSpace;
    FirVkExtent2D     imageExtent;
    uint32_t          imageArrayLayers;
    FirVkFlags        imageUsage;
    uint32_t          imageSharingMode;
    uint32_t          queueFamilyIndexCount;
    const uint32_t   *pQueueFamilyIndices;
    uint32_t          preTransform;
    uint32_t          compositeAlpha;
    uint32_t          presentMode;
    FirVkBool32       clipped;
    FirVkSwapchainKHR oldSwapchain;
} FirVkSwapchainCreateInfoKHR;

typedef struct FirVkImageCreateInfo {
    uint32_t        sType;
    const void     *pNext;
    FirVkFlags      flags;
    uint32_t        imageType;
    uint32_t        format;
    FirVkExtent3D   extent;
    uint32_t        mipLevels;
    uint32_t        arrayLayers;
    uint32_t        samples;
    uint32_t        tiling;
    FirVkFlags      usage;
    uint32_t        sharingMode;
    uint32_t        queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
    uint32_t        initialLayout;
} FirVkImageCreateInfo;

typedef struct FirVkComponentMapping {
    uint32_t r;
    uint32_t g;
    uint32_t b;
    uint32_t a;
} FirVkComponentMapping;

typedef struct FirVkImageSubresourceRange {
    FirVkFlags aspectMask;
    uint32_t   baseMipLevel;
    uint32_t   levelCount;
    uint32_t   baseArrayLayer;
    uint32_t   layerCount;
} FirVkImageSubresourceRange;

typedef struct FirVkImageViewCreateInfo {
    uint32_t                   sType;
    const void                *pNext;
    FirVkFlags                 flags;
    FirVkImage                 image;
    uint32_t                   viewType;
    uint32_t                   format;
    FirVkComponentMapping      components;
    FirVkImageSubresourceRange subresourceRange;
} FirVkImageViewCreateInfo;

typedef struct FirVkAttachmentDescription {
    FirVkFlags flags;
    uint32_t   format;
    uint32_t   samples;
    uint32_t   loadOp;
    uint32_t   storeOp;
    uint32_t   stencilLoadOp;
    uint32_t   stencilStoreOp;
    uint32_t   initialLayout;
    uint32_t   finalLayout;
} FirVkAttachmentDescription;

typedef struct FirVkAttachmentReference {
    uint32_t attachment;
    uint32_t layout;
} FirVkAttachmentReference;

typedef struct FirVkSubpassDescription {
    FirVkFlags                      flags;
    uint32_t                        pipelineBindPoint;
    uint32_t                        inputAttachmentCount;
    const FirVkAttachmentReference *pInputAttachments;
    uint32_t                        colorAttachmentCount;
    const FirVkAttachmentReference *pColorAttachments;
    const FirVkAttachmentReference *pResolveAttachments;
    const FirVkAttachmentReference *pDepthStencilAttachment;
    uint32_t                        preserveAttachmentCount;
    const uint32_t                 *pPreserveAttachments;
} FirVkSubpassDescription;

typedef struct FirVkSubpassDependency {
    uint32_t   srcSubpass;
    uint32_t   dstSubpass;
    FirVkFlags srcStageMask;
    FirVkFlags dstStageMask;
    FirVkFlags srcAccessMask;
    FirVkFlags dstAccessMask;
    FirVkFlags dependencyFlags;
} FirVkSubpassDependency;

typedef struct FirVkRenderPassCreateInfo {
    uint32_t                          sType;
    const void                       *pNext;
    FirVkFlags                        flags;
    uint32_t                          attachmentCount;
    const FirVkAttachmentDescription *pAttachments;
    uint32_t                          subpassCount;
    const FirVkSubpassDescription    *pSubpasses;
    uint32_t                          dependencyCount;
    const FirVkSubpassDependency     *pDependencies;
} FirVkRenderPassCreateInfo;

typedef struct FirVkFramebufferCreateInfo {
    uint32_t            sType;
    const void         *pNext;
    FirVkFlags          flags;
    FirVkRenderPass     renderPass;
    uint32_t            attachmentCount;
    const FirVkImageView *pAttachments;
    uint32_t            width;
    uint32_t            height;
    uint32_t            layers;
} FirVkFramebufferCreateInfo;

typedef struct FirVkShaderModuleCreateInfo {
    uint32_t        sType;
    const void     *pNext;
    FirVkFlags      flags;
    size_t          codeSize;
    const uint32_t *pCode;
} FirVkShaderModuleCreateInfo;

typedef struct FirVkPushConstantRange {
    FirVkFlags stageFlags;
    uint32_t   offset;
    uint32_t   size;
} FirVkPushConstantRange;

typedef struct FirVkPipelineLayoutCreateInfo {
    uint32_t                      sType;
    const void                   *pNext;
    FirVkFlags                    flags;
    uint32_t                      setLayoutCount;
    const uint64_t               *pSetLayouts;
    uint32_t                      pushConstantRangeCount;
    const FirVkPushConstantRange *pPushConstantRanges;
} FirVkPipelineLayoutCreateInfo;

typedef struct FirVkPipelineShaderStageCreateInfo {
    uint32_t          sType;
    const void       *pNext;
    FirVkFlags        flags;
    uint32_t          stage;
    FirVkShaderModule module;
    const char       *pName;
    const void       *pSpecializationInfo;
} FirVkPipelineShaderStageCreateInfo;

typedef struct FirVkVertexInputBindingDescription {
    uint32_t binding;
    uint32_t stride;
    uint32_t inputRate;
} FirVkVertexInputBindingDescription;

typedef struct FirVkVertexInputAttributeDescription {
    uint32_t location;
    uint32_t binding;
    uint32_t format;
    uint32_t offset;
} FirVkVertexInputAttributeDescription;

typedef struct FirVkPipelineVertexInputStateCreateInfo {
    uint32_t                                    sType;
    const void                                 *pNext;
    FirVkFlags                                  flags;
    uint32_t                                    vertexBindingDescriptionCount;
    const FirVkVertexInputBindingDescription   *pVertexBindingDescriptions;
    uint32_t                                    vertexAttributeDescriptionCount;
    const FirVkVertexInputAttributeDescription *pVertexAttributeDescriptions;
} FirVkPipelineVertexInputStateCreateInfo;

typedef struct FirVkPipelineInputAssemblyStateCreateInfo {
    uint32_t    sType;
    const void *pNext;
    FirVkFlags  flags;
    uint32_t    topology;
    FirVkBool32 primitiveRestartEnable;
} FirVkPipelineInputAssemblyStateCreateInfo;

typedef struct FirVkPipelineViewportStateCreateInfo {
    uint32_t             sType;
    const void          *pNext;
    FirVkFlags           flags;
    uint32_t             viewportCount;
    const FirVkViewport *pViewports;
    uint32_t             scissorCount;
    const FirVkRect2D   *pScissors;
} FirVkPipelineViewportStateCreateInfo;

typedef struct FirVkPipelineRasterizationStateCreateInfo {
    uint32_t    sType;
    const void *pNext;
    FirVkFlags  flags;
    FirVkBool32 depthClampEnable;
    FirVkBool32 rasterizerDiscardEnable;
    uint32_t    polygonMode;
    FirVkFlags  cullMode;
    uint32_t    frontFace;
    FirVkBool32 depthBiasEnable;
    float       depthBiasConstantFactor;
    float       depthBiasClamp;
    float       depthBiasSlopeFactor;
    float       lineWidth;
} FirVkPipelineRasterizationStateCreateInfo;

typedef struct FirVkPipelineMultisampleStateCreateInfo {
    uint32_t        sType;
    const void     *pNext;
    FirVkFlags      flags;
    uint32_t        rasterizationSamples;
    FirVkBool32     sampleShadingEnable;
    float           minSampleShading;
    const uint32_t *pSampleMask;
    FirVkBool32     alphaToCoverageEnable;
    FirVkBool32     alphaToOneEnable;
} FirVkPipelineMultisampleStateCreateInfo;

typedef struct FirVkStencilOpState {
    uint32_t failOp;
    uint32_t passOp;
    uint32_t depthFailOp;
    uint32_t compareOp;
    uint32_t compareMask;
    uint32_t writeMask;
    uint32_t reference;
} FirVkStencilOpState;

typedef struct FirVkPipelineDepthStencilStateCreateInfo {
    uint32_t            sType;
    const void         *pNext;
    FirVkFlags          flags;
    FirVkBool32         depthTestEnable;
    FirVkBool32         depthWriteEnable;
    uint32_t            depthCompareOp;
    FirVkBool32         depthBoundsTestEnable;
    FirVkBool32         stencilTestEnable;
    FirVkStencilOpState front;
    FirVkStencilOpState back;
    float               minDepthBounds;
    float               maxDepthBounds;
} FirVkPipelineDepthStencilStateCreateInfo;

typedef struct FirVkPipelineColorBlendAttachmentState {
    FirVkBool32 blendEnable;
    uint32_t    srcColorBlendFactor;
    uint32_t    dstColorBlendFactor;
    uint32_t    colorBlendOp;
    uint32_t    srcAlphaBlendFactor;
    uint32_t    dstAlphaBlendFactor;
    uint32_t    alphaBlendOp;
    FirVkFlags  colorWriteMask;
} FirVkPipelineColorBlendAttachmentState;

typedef struct FirVkPipelineColorBlendStateCreateInfo {
    uint32_t                                      sType;
    const void                                   *pNext;
    FirVkFlags                                    flags;
    FirVkBool32                                   logicOpEnable;
    uint32_t                                      logicOp;
    uint32_t                                      attachmentCount;
    const FirVkPipelineColorBlendAttachmentState *pAttachments;
    float                                         blendConstants[4];
} FirVkPipelineColorBlendStateCreateInfo;

typedef struct FirVkPipelineDynamicStateCreateInfo {
    uint32_t        sType;
    const void     *pNext;
    FirVkFlags      flags;
    uint32_t        dynamicStateCount;
    const uint32_t *pDynamicStates;
} FirVkPipelineDynamicStateCreateInfo;

typedef struct FirVkGraphicsPipelineCreateInfo {
    uint32_t                                         sType;
    const void                                      *pNext;
    FirVkFlags                                       flags;
    uint32_t                                         stageCount;
    const FirVkPipelineShaderStageCreateInfo        *pStages;
    const FirVkPipelineVertexInputStateCreateInfo   *pVertexInputState;
    const FirVkPipelineInputAssemblyStateCreateInfo *pInputAssemblyState;
    const void                                      *pTessellationState;
    const FirVkPipelineViewportStateCreateInfo      *pViewportState;
    const FirVkPipelineRasterizationStateCreateInfo *pRasterizationState;
    const FirVkPipelineMultisampleStateCreateInfo   *pMultisampleState;
    const FirVkPipelineDepthStencilStateCreateInfo  *pDepthStencilState;
    const FirVkPipelineColorBlendStateCreateInfo    *pColorBlendState;
    const FirVkPipelineDynamicStateCreateInfo       *pDynamicState;
    FirVkPipelineLayout                              layout;
    FirVkRenderPass                                  renderPass;
    uint32_t                                         subpass;
    FirVkPipeline                                    basePipelineHandle;
    int32_t                                          basePipelineIndex;
} FirVkGraphicsPipelineCreateInfo;

typedef struct FirVkCommandPoolCreateInfo {
    uint32_t    sType;
    const void *pNext;
    FirVkFlags  flags;
    uint32_t    queueFamilyIndex;
} FirVkCommandPoolCreateInfo;

typedef struct FirVkCommandBufferAllocateInfo {
    uint32_t         sType;
    const void      *pNext;
    FirVkCommandPool commandPool;
    uint32_t         level;
    uint32_t         commandBufferCount;
} FirVkCommandBufferAllocateInfo;

typedef struct FirVkCommandBufferBeginInfo {
    uint32_t    sType;
    const void *pNext;
    FirVkFlags  flags;
    const void *pInheritanceInfo;
} FirVkCommandBufferBeginInfo;

typedef union FirVkClearColorValue {
    float    float32[4];
    int32_t  int32[4];
    uint32_t uint32[4];
} FirVkClearColorValue;

typedef struct FirVkClearDepthStencilValue {
    float    depth;
    uint32_t stencil;
} FirVkClearDepthStencilValue;

typedef union FirVkClearValue {
    FirVkClearColorValue        color;
    FirVkClearDepthStencilValue depthStencil;
} FirVkClearValue;

typedef struct FirVkRenderPassBeginInfo {
    uint32_t               sType;
    const void            *pNext;
    FirVkRenderPass        renderPass;
    FirVkFramebuffer       framebuffer;
    FirVkRect2D            renderArea;
    uint32_t               clearValueCount;
    const FirVkClearValue *pClearValues;
} FirVkRenderPassBeginInfo;

typedef struct FirVkSemaphoreCreateInfo {
    uint32_t    sType;
    const void *pNext;
    FirVkFlags  flags;
} FirVkSemaphoreCreateInfo;

typedef struct FirVkFenceCreateInfo {
    uint32_t    sType;
    const void *pNext;
    FirVkFlags  flags;
} FirVkFenceCreateInfo;

typedef struct FirVkSubmitInfo {
    uint32_t                  sType;
    const void               *pNext;
    uint32_t                  waitSemaphoreCount;
    const FirVkSemaphore     *pWaitSemaphores;
    const FirVkFlags         *pWaitDstStageMask;
    uint32_t                  commandBufferCount;
    const FirVkCommandBuffer *pCommandBuffers;
    uint32_t                  signalSemaphoreCount;
    const FirVkSemaphore     *pSignalSemaphores;
} FirVkSubmitInfo;

typedef struct FirVkPresentInfoKHR {
    uint32_t                 sType;
    const void              *pNext;
    uint32_t                 waitSemaphoreCount;
    const FirVkSemaphore    *pWaitSemaphores;
    uint32_t                 swapchainCount;
    const FirVkSwapchainKHR *pSwapchains;
    const uint32_t          *pImageIndices;
    FirVkResult             *pResults;
} FirVkPresentInfoKHR;

typedef struct FirVkImageMemoryBarrier {
    uint32_t                   sType;
    const void                *pNext;
    FirVkFlags                 srcAccessMask;
    FirVkFlags                 dstAccessMask;
    uint32_t                   oldLayout;
    uint32_t                   newLayout;
    uint32_t                   srcQueueFamilyIndex;
    uint32_t                   dstQueueFamilyIndex;
    FirVkImage                 image;
    FirVkImageSubresourceRange subresourceRange;
} FirVkImageMemoryBarrier;

typedef struct FirVkImageSubresourceLayers {
    FirVkFlags aspectMask;
    uint32_t   mipLevel;
    uint32_t   baseArrayLayer;
    uint32_t   layerCount;
} FirVkImageSubresourceLayers;

typedef struct FirVkBufferImageCopy {
    FirVkDeviceSize             bufferOffset;
    uint32_t                    bufferRowLength;
    uint32_t                    bufferImageHeight;
    FirVkImageSubresourceLayers imageSubresource;
    FirVkOffset3D               imageOffset;
    FirVkExtent3D               imageExtent;
} FirVkBufferImageCopy;

typedef struct FirVkSamplerCreateInfo {
    uint32_t    sType;
    const void *pNext;
    FirVkFlags  flags;
    uint32_t    magFilter;
    uint32_t    minFilter;
    uint32_t    mipmapMode;
    uint32_t    addressModeU;
    uint32_t    addressModeV;
    uint32_t    addressModeW;
    float       mipLodBias;
    FirVkBool32 anisotropyEnable;
    float       maxAnisotropy;
    FirVkBool32 compareEnable;
    uint32_t    compareOp;
    float       minLod;
    float       maxLod;
    uint32_t    borderColor;
    FirVkBool32 unnormalizedCoordinates;
} FirVkSamplerCreateInfo;

typedef struct FirVkDescriptorSetLayoutBinding {
    uint32_t            binding;
    uint32_t            descriptorType;
    uint32_t            descriptorCount;
    FirVkFlags          stageFlags;
    const FirVkSampler *pImmutableSamplers;
} FirVkDescriptorSetLayoutBinding;

typedef struct FirVkDescriptorSetLayoutCreateInfo {
    uint32_t                               sType;
    const void                            *pNext;
    FirVkFlags                             flags;
    uint32_t                               bindingCount;
    const FirVkDescriptorSetLayoutBinding *pBindings;
} FirVkDescriptorSetLayoutCreateInfo;

typedef struct FirVkDescriptorPoolSize {
    uint32_t type;
    uint32_t descriptorCount;
} FirVkDescriptorPoolSize;

typedef struct FirVkDescriptorPoolCreateInfo {
    uint32_t                       sType;
    const void                    *pNext;
    FirVkFlags                     flags;
    uint32_t                       maxSets;
    uint32_t                       poolSizeCount;
    const FirVkDescriptorPoolSize *pPoolSizes;
} FirVkDescriptorPoolCreateInfo;

typedef struct FirVkDescriptorSetAllocateInfo {
    uint32_t                        sType;
    const void                     *pNext;
    FirVkDescriptorPool             descriptorPool;
    uint32_t                        descriptorSetCount;
    const FirVkDescriptorSetLayout *pSetLayouts;
} FirVkDescriptorSetAllocateInfo;

typedef struct FirVkDescriptorImageInfo {
    FirVkSampler   sampler;
    FirVkImageView imageView;
    uint32_t       imageLayout;
} FirVkDescriptorImageInfo;

typedef struct FirVkWriteDescriptorSet {
    uint32_t                        sType;
    const void                     *pNext;
    FirVkDescriptorSet              dstSet;
    uint32_t                        dstBinding;
    uint32_t                        dstArrayElement;
    uint32_t                        descriptorCount;
    uint32_t                        descriptorType;
    const FirVkDescriptorImageInfo *pImageInfo;
    const void                     *pBufferInfo;
    const void                     *pTexelBufferView;
} FirVkWriteDescriptorSet;

/* Function pointer typedefs for Vulkan 1.x 3D pipeline */
typedef FirPfnVkVoidFunction (FIR_VKAPI_PTR *FirPfnVkGetDeviceProcAddr)(
    FirVkDevice device, const char *pName);
typedef void (FIR_VKAPI_PTR *FirPfnVkGetPhysicalDeviceFormatProperties)(
    FirVkPhysicalDevice physicalDevice, uint32_t format,
    FirVkFormatProperties *pFormatProperties);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroySurfaceKHR)(
    FirVkInstance instance, FirVkSurfaceKHR surface, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkGetPhysicalDeviceSurfaceSupportKHR)(
    FirVkPhysicalDevice physicalDevice, uint32_t queueFamilyIndex,
    FirVkSurfaceKHR surface, FirVkBool32 *pSupported);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkGetPhysicalDeviceSurfaceCapabilitiesKHR)(
    FirVkPhysicalDevice physicalDevice, FirVkSurfaceKHR surface,
    FirVkSurfaceCapabilitiesKHR *pSurfaceCapabilities);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkGetPhysicalDeviceSurfaceFormatsKHR)(
    FirVkPhysicalDevice physicalDevice, FirVkSurfaceKHR surface,
    uint32_t *pSurfaceFormatCount, FirVkSurfaceFormatKHR *pSurfaceFormats);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkGetPhysicalDeviceSurfacePresentModesKHR)(
    FirVkPhysicalDevice physicalDevice, FirVkSurfaceKHR surface,
    uint32_t *pPresentModeCount, uint32_t *pPresentModes);

typedef void (FIR_VKAPI_PTR *FirPfnVkGetDeviceQueue)(
    FirVkDevice device, uint32_t queueFamilyIndex, uint32_t queueIndex,
    FirVkQueue *pQueue);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkDeviceWaitIdle)(FirVkDevice device);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateSwapchainKHR)(
    FirVkDevice device, const FirVkSwapchainCreateInfoKHR *pCreateInfo,
    const void *pAllocator, FirVkSwapchainKHR *pSwapchain);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroySwapchainKHR)(
    FirVkDevice device, FirVkSwapchainKHR swapchain, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkGetSwapchainImagesKHR)(
    FirVkDevice device, FirVkSwapchainKHR swapchain,
    uint32_t *pSwapchainImageCount, FirVkImage *pSwapchainImages);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkAcquireNextImageKHR)(
    FirVkDevice device, FirVkSwapchainKHR swapchain, uint64_t timeout,
    FirVkSemaphore semaphore, FirVkFence fence, uint32_t *pImageIndex);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkQueuePresentKHR)(
    FirVkQueue queue, const FirVkPresentInfoKHR *pPresentInfo);

typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateImage)(
    FirVkDevice device, const FirVkImageCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkImage *pImage);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyImage)(
    FirVkDevice device, FirVkImage image, const void *pAllocator);
typedef void (FIR_VKAPI_PTR *FirPfnVkGetImageMemoryRequirements)(
    FirVkDevice device, FirVkImage image,
    FirVkMemoryRequirements *pMemoryRequirements);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkBindImageMemory)(
    FirVkDevice device, FirVkImage image, FirVkDeviceMemory memory,
    FirVkDeviceSize memoryOffset);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateImageView)(
    FirVkDevice device, const FirVkImageViewCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkImageView *pView);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyImageView)(
    FirVkDevice device, FirVkImageView imageView, const void *pAllocator);

typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateRenderPass)(
    FirVkDevice device, const FirVkRenderPassCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkRenderPass *pRenderPass);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyRenderPass)(
    FirVkDevice device, FirVkRenderPass renderPass, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateFramebuffer)(
    FirVkDevice device, const FirVkFramebufferCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkFramebuffer *pFramebuffer);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyFramebuffer)(
    FirVkDevice device, FirVkFramebuffer framebuffer, const void *pAllocator);

typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateShaderModule)(
    FirVkDevice device, const FirVkShaderModuleCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkShaderModule *pShaderModule);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyShaderModule)(
    FirVkDevice device, FirVkShaderModule shaderModule, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreatePipelineLayout)(
    FirVkDevice device, const FirVkPipelineLayoutCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkPipelineLayout *pPipelineLayout);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyPipelineLayout)(
    FirVkDevice device, FirVkPipelineLayout pipelineLayout, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateGraphicsPipelines)(
    FirVkDevice device, FirVkPipelineCache pipelineCache,
    uint32_t createInfoCount, const FirVkGraphicsPipelineCreateInfo *pCreateInfos,
    const void *pAllocator, FirVkPipeline *pPipelines);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyPipeline)(
    FirVkDevice device, FirVkPipeline pipeline, const void *pAllocator);

typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateCommandPool)(
    FirVkDevice device, const FirVkCommandPoolCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkCommandPool *pCommandPool);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyCommandPool)(
    FirVkDevice device, FirVkCommandPool commandPool, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkAllocateCommandBuffers)(
    FirVkDevice device, const FirVkCommandBufferAllocateInfo *pAllocateInfo,
    FirVkCommandBuffer *pCommandBuffers);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkResetCommandBuffer)(
    FirVkCommandBuffer commandBuffer, FirVkFlags flags);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkBeginCommandBuffer)(
    FirVkCommandBuffer commandBuffer, const FirVkCommandBufferBeginInfo *pBeginInfo);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkEndCommandBuffer)(
    FirVkCommandBuffer commandBuffer);

typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateSemaphore)(
    FirVkDevice device, const FirVkSemaphoreCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkSemaphore *pSemaphore);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroySemaphore)(
    FirVkDevice device, FirVkSemaphore semaphore, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateFence)(
    FirVkDevice device, const FirVkFenceCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkFence *pFence);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyFence)(
    FirVkDevice device, FirVkFence fence, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkWaitForFences)(
    FirVkDevice device, uint32_t fenceCount, const FirVkFence *pFences,
    FirVkBool32 waitAll, uint64_t timeout);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkResetFences)(
    FirVkDevice device, uint32_t fenceCount, const FirVkFence *pFences);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkQueueSubmit)(
    FirVkQueue queue, uint32_t submitCount, const FirVkSubmitInfo *pSubmits,
    FirVkFence fence);

typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkMapMemory)(
    FirVkDevice device, FirVkDeviceMemory memory, FirVkDeviceSize offset,
    FirVkDeviceSize size, FirVkFlags flags, void **ppData);
typedef void (FIR_VKAPI_PTR *FirPfnVkUnmapMemory)(
    FirVkDevice device, FirVkDeviceMemory memory);

typedef void (FIR_VKAPI_PTR *FirPfnVkCmdBeginRenderPass)(
    FirVkCommandBuffer commandBuffer, const FirVkRenderPassBeginInfo *pRenderPassBegin,
    uint32_t contents);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdEndRenderPass)(
    FirVkCommandBuffer commandBuffer);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdBindPipeline)(
    FirVkCommandBuffer commandBuffer, uint32_t pipelineBindPoint, FirVkPipeline pipeline);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdSetViewport)(
    FirVkCommandBuffer commandBuffer, uint32_t firstViewport,
    uint32_t viewportCount, const FirVkViewport *pViewports);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdSetScissor)(
    FirVkCommandBuffer commandBuffer, uint32_t firstScissor,
    uint32_t scissorCount, const FirVkRect2D *pScissors);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdPushConstants)(
    FirVkCommandBuffer commandBuffer, FirVkPipelineLayout layout,
    FirVkFlags stageFlags, uint32_t offset, uint32_t size, const void *pValues);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdBindVertexBuffers)(
    FirVkCommandBuffer commandBuffer, uint32_t firstBinding, uint32_t bindingCount,
    const FirVkBuffer *pBuffers, const FirVkDeviceSize *pOffsets);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdDraw)(
    FirVkCommandBuffer commandBuffer, uint32_t vertexCount, uint32_t instanceCount,
    uint32_t firstVertex, uint32_t firstInstance);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdPipelineBarrier)(
    FirVkCommandBuffer commandBuffer, FirVkFlags srcStageMask, FirVkFlags dstStageMask,
    FirVkFlags dependencyFlags, uint32_t memoryBarrierCount, const void *pMemoryBarriers,
    uint32_t bufferMemoryBarrierCount, const void *pBufferMemoryBarriers,
    uint32_t imageMemoryBarrierCount, const FirVkImageMemoryBarrier *pImageMemoryBarriers);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdCopyImageToBuffer)(
    FirVkCommandBuffer commandBuffer, FirVkImage srcImage, uint32_t srcImageLayout,
    FirVkBuffer dstBuffer, uint32_t regionCount, const FirVkBufferImageCopy *pRegions);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdCopyBufferToImage)(
    FirVkCommandBuffer commandBuffer, FirVkBuffer srcBuffer, FirVkImage dstImage,
    uint32_t dstImageLayout, uint32_t regionCount, const FirVkBufferImageCopy *pRegions);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkQueueWaitIdle)(FirVkQueue queue);
typedef void (FIR_VKAPI_PTR *FirPfnVkFreeCommandBuffers)(
    FirVkDevice device, FirVkCommandPool commandPool, uint32_t commandBufferCount,
    const FirVkCommandBuffer *pCommandBuffers);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateSampler)(
    FirVkDevice device, const FirVkSamplerCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkSampler *pSampler);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroySampler)(
    FirVkDevice device, FirVkSampler sampler, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateDescriptorSetLayout)(
    FirVkDevice device, const FirVkDescriptorSetLayoutCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkDescriptorSetLayout *pSetLayout);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyDescriptorSetLayout)(
    FirVkDevice device, FirVkDescriptorSetLayout descriptorSetLayout, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkCreateDescriptorPool)(
    FirVkDevice device, const FirVkDescriptorPoolCreateInfo *pCreateInfo,
    const void *pAllocator, FirVkDescriptorPool *pDescriptorPool);
typedef void (FIR_VKAPI_PTR *FirPfnVkDestroyDescriptorPool)(
    FirVkDevice device, FirVkDescriptorPool descriptorPool, const void *pAllocator);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkAllocateDescriptorSets)(
    FirVkDevice device, const FirVkDescriptorSetAllocateInfo *pAllocateInfo,
    FirVkDescriptorSet *pDescriptorSets);
typedef FirVkResult (FIR_VKAPI_PTR *FirPfnVkFreeDescriptorSets)(
    FirVkDevice device, FirVkDescriptorPool descriptorPool, uint32_t descriptorSetCount,
    const FirVkDescriptorSet *pDescriptorSets);
typedef void (FIR_VKAPI_PTR *FirPfnVkUpdateDescriptorSets)(
    FirVkDevice device, uint32_t descriptorWriteCount,
    const FirVkWriteDescriptorSet *pDescriptorWrites,
    uint32_t descriptorCopyCount, const void *pDescriptorCopies);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdBindDescriptorSets)(
    FirVkCommandBuffer commandBuffer, uint32_t pipelineBindPoint,
    FirVkPipelineLayout layout, uint32_t firstSet, uint32_t descriptorSetCount,
    const FirVkDescriptorSet *pDescriptorSets, uint32_t dynamicOffsetCount,
    const uint32_t *pDynamicOffsets);
typedef void (FIR_VKAPI_PTR *FirPfnVkCmdSetBlendConstants)(
    FirVkCommandBuffer commandBuffer, const float blendConstants[4]);

/* Embedded SPIR-V 1.0 Shaders (GLSL 450: pos/color/uv/normal + sampler2D u_tex, compiled via /usr/bin/glslc --target-env=vulkan1.0 -O, validated via spirv-val) */
static const uint32_t FIR_VK3D_VERT_SPV[300] = {
    0x07230203U, 0x00010000U, 0x000D000BU, 0x00000030U, 0x00000000U, 0x00020011U,
    0x00000001U, 0x0006000BU, 0x00000001U, 0x4C534C47U, 0x6474732EU, 0x3035342EU,
    0x00000000U, 0x0003000EU, 0x00000000U, 0x00000001U, 0x000D000FU, 0x00000000U,
    0x00000004U, 0x6E69616DU, 0x00000000U, 0x0000000DU, 0x00000019U, 0x00000024U,
    0x00000025U, 0x00000029U, 0x0000002BU, 0x0000002DU, 0x0000002EU, 0x00030047U,
    0x0000000BU, 0x00000002U, 0x00050048U, 0x0000000BU, 0x00000000U, 0x0000000BU,
    0x00000000U, 0x00050048U, 0x0000000BU, 0x00000001U, 0x0000000BU, 0x00000001U,
    0x00050048U, 0x0000000BU, 0x00000002U, 0x0000000BU, 0x00000003U, 0x00050048U,
    0x0000000BU, 0x00000003U, 0x0000000BU, 0x00000004U, 0x00030047U, 0x00000011U,
    0x00000002U, 0x00040048U, 0x00000011U, 0x00000000U, 0x00000005U, 0x00050048U,
    0x00000011U, 0x00000000U, 0x00000007U, 0x00000010U, 0x00050048U, 0x00000011U,
    0x00000000U, 0x00000023U, 0x00000000U, 0x00040047U, 0x00000019U, 0x0000001EU,
    0x00000000U, 0x00040047U, 0x00000024U, 0x0000001EU, 0x00000000U, 0x00040047U,
    0x00000025U, 0x0000001EU, 0x00000001U, 0x00040047U, 0x00000029U, 0x0000001EU,
    0x00000001U, 0x00040047U, 0x0000002BU, 0x0000001EU, 0x00000002U, 0x00040047U,
    0x0000002DU, 0x0000001EU, 0x00000002U, 0x00040047U, 0x0000002EU, 0x0000001EU,
    0x00000003U, 0x00020013U, 0x00000002U, 0x00030021U, 0x00000003U, 0x00000002U,
    0x00030016U, 0x00000006U, 0x00000020U, 0x00040017U, 0x00000007U, 0x00000006U,
    0x00000004U, 0x00040015U, 0x00000008U, 0x00000020U, 0x00000000U, 0x0004002BU,
    0x00000008U, 0x00000009U, 0x00000001U, 0x0004001CU, 0x0000000AU, 0x00000006U,
    0x00000009U, 0x0006001EU, 0x0000000BU, 0x00000007U, 0x00000006U, 0x0000000AU,
    0x0000000AU, 0x00040020U, 0x0000000CU, 0x00000003U, 0x0000000BU, 0x0004003BU,
    0x0000000CU, 0x0000000DU, 0x00000003U, 0x00040015U, 0x0000000EU, 0x00000020U,
    0x00000001U, 0x0004002BU, 0x0000000EU, 0x0000000FU, 0x00000000U, 0x00040018U,
    0x00000010U, 0x00000007U, 0x00000004U, 0x0003001EU, 0x00000011U, 0x00000010U,
    0x00040020U, 0x00000012U, 0x00000009U, 0x00000011U, 0x0004003BU, 0x00000012U,
    0x00000013U, 0x00000009U, 0x00040020U, 0x00000014U, 0x00000009U, 0x00000010U,
    0x00040017U, 0x00000017U, 0x00000006U, 0x00000003U, 0x00040020U, 0x00000018U,
    0x00000001U, 0x00000017U, 0x0004003BU, 0x00000018U, 0x00000019U, 0x00000001U,
    0x0004002BU, 0x00000006U, 0x0000001BU, 0x3F800000U, 0x00040020U, 0x00000021U,
    0x00000003U, 0x00000007U, 0x00040020U, 0x00000023U, 0x00000003U, 0x00000017U,
    0x0004003BU, 0x00000023U, 0x00000024U, 0x00000003U, 0x0004003BU, 0x00000018U,
    0x00000025U, 0x00000001U, 0x00040017U, 0x00000027U, 0x00000006U, 0x00000002U,
    0x00040020U, 0x00000028U, 0x00000003U, 0x00000027U, 0x0004003BU, 0x00000028U,
    0x00000029U, 0x00000003U, 0x00040020U, 0x0000002AU, 0x00000001U, 0x00000027U,
    0x0004003BU, 0x0000002AU, 0x0000002BU, 0x00000001U, 0x0004003BU, 0x00000023U,
    0x0000002DU, 0x00000003U, 0x0004003BU, 0x00000018U, 0x0000002EU, 0x00000001U,
    0x00050036U, 0x00000002U, 0x00000004U, 0x00000000U, 0x00000003U, 0x000200F8U,
    0x00000005U, 0x00050041U, 0x00000014U, 0x00000015U, 0x00000013U, 0x0000000FU,
    0x0004003DU, 0x00000010U, 0x00000016U, 0x00000015U, 0x0004003DU, 0x00000017U,
    0x0000001AU, 0x00000019U, 0x00050051U, 0x00000006U, 0x0000001CU, 0x0000001AU,
    0x00000000U, 0x00050051U, 0x00000006U, 0x0000001DU, 0x0000001AU, 0x00000001U,
    0x00050051U, 0x00000006U, 0x0000001EU, 0x0000001AU, 0x00000002U, 0x00070050U,
    0x00000007U, 0x0000001FU, 0x0000001CU, 0x0000001DU, 0x0000001EU, 0x0000001BU,
    0x00050091U, 0x00000007U, 0x00000020U, 0x00000016U, 0x0000001FU, 0x00050041U,
    0x00000021U, 0x00000022U, 0x0000000DU, 0x0000000FU, 0x0003003EU, 0x00000022U,
    0x00000020U, 0x0004003DU, 0x00000017U, 0x00000026U, 0x00000025U, 0x0003003EU,
    0x00000024U, 0x00000026U, 0x0004003DU, 0x00000027U, 0x0000002CU, 0x0000002BU,
    0x0003003EU, 0x00000029U, 0x0000002CU, 0x0004003DU, 0x00000017U, 0x0000002FU,
    0x0000002EU, 0x0003003EU, 0x0000002DU, 0x0000002FU, 0x000100FDU, 0x00010038U,
};

static const uint32_t FIR_VK3D_FRAG_SPV[180] = {
    0x07230203U, 0x00010000U, 0x000D000BU, 0x00000026U, 0x00000000U, 0x00020011U,
    0x00000001U, 0x0006000BU, 0x00000001U, 0x4C534C47U, 0x6474732EU, 0x3035342EU,
    0x00000000U, 0x0003000EU, 0x00000000U, 0x00000001U, 0x0008000FU, 0x00000004U,
    0x00000004U, 0x6E69616DU, 0x00000000U, 0x00000011U, 0x00000015U, 0x00000018U,
    0x00030010U, 0x00000004U, 0x00000007U, 0x00040047U, 0x0000000DU, 0x00000021U,
    0x00000000U, 0x00040047U, 0x0000000DU, 0x00000022U, 0x00000000U, 0x00040047U,
    0x00000011U, 0x0000001EU, 0x00000001U, 0x00040047U, 0x00000015U, 0x0000001EU,
    0x00000000U, 0x00040047U, 0x00000018U, 0x0000001EU, 0x00000000U, 0x00020013U,
    0x00000002U, 0x00030021U, 0x00000003U, 0x00000002U, 0x00030016U, 0x00000006U,
    0x00000020U, 0x00040017U, 0x00000007U, 0x00000006U, 0x00000004U, 0x00090019U,
    0x0000000AU, 0x00000006U, 0x00000001U, 0x00000000U, 0x00000000U, 0x00000000U,
    0x00000001U, 0x00000000U, 0x0003001BU, 0x0000000BU, 0x0000000AU, 0x00040020U,
    0x0000000CU, 0x00000000U, 0x0000000BU, 0x0004003BU, 0x0000000CU, 0x0000000DU,
    0x00000000U, 0x00040017U, 0x0000000FU, 0x00000006U, 0x00000002U, 0x00040020U,
    0x00000010U, 0x00000001U, 0x0000000FU, 0x0004003BU, 0x00000010U, 0x00000011U,
    0x00000001U, 0x00040020U, 0x00000014U, 0x00000003U, 0x00000007U, 0x0004003BU,
    0x00000014U, 0x00000015U, 0x00000003U, 0x00040017U, 0x00000016U, 0x00000006U,
    0x00000003U, 0x00040020U, 0x00000017U, 0x00000001U, 0x00000016U, 0x0004003BU,
    0x00000017U, 0x00000018U, 0x00000001U, 0x00050036U, 0x00000002U, 0x00000004U,
    0x00000000U, 0x00000003U, 0x000200F8U, 0x00000005U, 0x0004003DU, 0x0000000BU,
    0x0000000EU, 0x0000000DU, 0x0004003DU, 0x0000000FU, 0x00000012U, 0x00000011U,
    0x00050057U, 0x00000007U, 0x00000013U, 0x0000000EU, 0x00000012U, 0x0004003DU,
    0x00000016U, 0x00000019U, 0x00000018U, 0x0008004FU, 0x00000016U, 0x0000001BU,
    0x00000013U, 0x00000013U, 0x00000000U, 0x00000001U, 0x00000002U, 0x00050085U,
    0x00000016U, 0x0000001CU, 0x00000019U, 0x0000001BU, 0x00050051U, 0x00000006U,
    0x00000021U, 0x00000013U, 0x00000003U, 0x00050051U, 0x00000006U, 0x00000022U,
    0x0000001CU, 0x00000000U, 0x00050051U, 0x00000006U, 0x00000023U, 0x0000001CU,
    0x00000001U, 0x00050051U, 0x00000006U, 0x00000024U, 0x0000001CU, 0x00000002U,
    0x00070050U, 0x00000007U, 0x00000025U, 0x00000022U, 0x00000023U, 0x00000024U,
    0x00000021U, 0x0003003EU, 0x00000015U, 0x00000025U, 0x000100FDU, 0x00010038U,
};

#define FIR_VK3D_MAX_SWAP_IMGS   8
#define FIR_VK3D_MAX_VERTS       262144U
#define FIR_VK3D_HUD_MAX_VERTS   32768U
#define FIR_VK3D_SKY_MAX_VERTS   12U
#define FIR_VK3D_3D_MAX_VERTS    (FIR_VK3D_MAX_VERTS - FIR_VK3D_HUD_MAX_VERTS - FIR_VK3D_SKY_MAX_VERTS)
#define FIR_VK3D_SKY_BASE_VERT   (FIR_VK3D_MAX_VERTS - FIR_VK3D_SKY_MAX_VERTS)
#define FIR_VK3D_VERT_FLOATS     11U
#define FIR_VK3D_VERT_STRIDE     (FIR_VK3D_VERT_FLOATS * 4U)
#define FIR_VK3D_MAX_TEXTURES    32
#define FIR_VK3D_MAX_MESHES      64
#define FIR_VK3D_MAX_BATCHES     4096U
#define FIR_VK3D_MAX_HUD_BATCHES 1024U

typedef struct FirVk3dTexSlot {
    int                used;
    uint32_t           width;
    uint32_t           height;
    FirVkImage         image;
    FirVkDeviceMemory  mem;
    FirVkImageView     view;
    FirVkSampler       sampler;
    FirVkDescriptorSet desc_set;
} FirVk3dTexSlot;

typedef struct FirVk3dBatch {
    uint32_t first_vert;
    uint32_t vert_count;
    int32_t  tex_handle;
    uint8_t  blend;
    float    alpha;
} FirVk3dBatch;

typedef struct FirVk3dMeshTri {
    float p[3][3];
    float uv[3][2];
    float n[3][3];
} FirVk3dMeshTri;

typedef struct FirVk3dMeshSlot {
    int             used;
    uint32_t        tri_count;
    FirVk3dMeshTri *tris;
} FirVk3dMeshSlot;

typedef struct FirVk3dLight {
    int   active;
    float dir[3];
    float color[3];
    float intensity;
} FirVk3dLight;

typedef struct FirVk3dState {
    int   initialized;
    int   quit;
    int   sdl_inited;
    void *sdl_lib;
    void *vk_lib;
    void *sdl_win;

    /* SDL2 dynamic function pointers */
    int             (*sdl_init)(uint32_t flags);
    void            (*sdl_quit)(void);
    void           *(*sdl_create_win)(const char *title, int x, int y, int w, int h, uint32_t flags);
    void            (*sdl_destroy_win)(void *win);
    int             (*sdl_poll_event)(void *ev);
    const uint8_t  *(*sdl_get_kbd)(int *numkeys);
    uint32_t        (*sdl_get_mouse)(int *x, int *y);
    int             (*sdl_vk_get_exts)(void *win, unsigned int *count, const char **names);
    int             (*sdl_vk_create_surf)(void *win, FirVkInstance inst, FirVkSurfaceKHR *surf);

    /* Vulkan handles */
    FirVkInstance                       instance;
    FirVkSurfaceKHR                     surface;
    FirVkPhysicalDevice                 phys_dev;
    FirVkDevice                         device;
    FirVkQueue                          graphics_queue;
    FirVkQueue                          present_queue;
    uint32_t                            graphics_qf;
    uint32_t                            present_qf;
    FirVkPhysicalDeviceProperties       props;
    FirVkPhysicalDeviceMemoryProperties mem_props;

    FirVkSwapchainKHR swapchain;
    uint32_t          swap_format;
    uint32_t          swap_color_space;
    int               swap_is_bgra;
    int               can_transfer_src;
    uint32_t          swap_w;
    uint32_t          swap_h;
    uint32_t          cur_w;
    uint32_t          cur_h;
    int               need_recreate;
    uint32_t          swap_img_count;
    FirVkImage        swap_imgs[FIR_VK3D_MAX_SWAP_IMGS];
    FirVkImageView    swap_views[FIR_VK3D_MAX_SWAP_IMGS];
    FirVkFramebuffer  framebuffers[FIR_VK3D_MAX_SWAP_IMGS];

    uint32_t          depth_format;
    FirVkImage        depth_img;
    FirVkDeviceMemory depth_mem;
    FirVkImageView    depth_view;

    FirVkRenderPass          render_pass;
    FirVkShaderModule        vert_mod;
    FirVkShaderModule        frag_mod;
    FirVkDescriptorSetLayout desc_layout;
    FirVkDescriptorPool      desc_pool;
    FirVkPipelineLayout      pipe_layout;
    FirVkPipeline            pipeline;
    FirVkPipeline            pipeline_blend;
    FirVkPipeline            pipeline_blend_const;

    FirVkCommandPool   cmd_pool;
    FirVkCommandBuffer cmd_buf;
    FirVkSemaphore     img_avail_sem;
    FirVkSemaphore     render_done_sem;
    FirVkFence         in_flight_fence;

    /* Persistent mapped host-visible vertex buffer (11 floats per vertex: x,y,z,r,g,b,u,v,nx,ny,nz) */
    FirVkBuffer       vb_buf;
    FirVkDeviceMemory vb_mem;
    float            *vb_ptr;
    uint32_t          vert_count;
    uint32_t          hud_vert_count;

    /* Texture slots (0 = default 1x1 white, 1..32 = user textures) & draw batching */
    FirVk3dTexSlot    textures[FIR_VK3D_MAX_TEXTURES + 1];
    int32_t           cur_tex;
    uint8_t           cur_blend;
    uint32_t          batch_count;
    FirVk3dBatch      batches[FIR_VK3D_MAX_BATCHES];
    uint32_t          hud_batch_count;
    FirVk3dBatch      hud_batches[FIR_VK3D_MAX_HUD_BATCHES];

    /* Frame state */
    float    clear_r;
    float    clear_g;
    float    clear_b;
    float    mvp[16];
    float    view[16];
    int      has_view;
    uint64_t cam_x;
    uint64_t cam_y;
    uint64_t cam_z;
    uint64_t cam_yaw;
    uint64_t cam_pitch;
    uint64_t frame_count;
    uint64_t fps_window_start_ns;
    uint64_t fps_window_frames;
    uint64_t fps_current;
    int      dump_done;

    /* Input state (keyboard 0..255 + mouse position & button bitmask) */
    uint8_t  key_down[256];
    int32_t  mouse_x;
    int32_t  mouse_y;
    int32_t  mouse_btn;

    /* Vulkan function pointers */
    FirPfnVkGetInstanceProcAddr                    vkGetInstanceProcAddr;
    FirPfnVkCreateInstance                         vkCreateInstance;
    FirPfnVkDestroyInstance                        vkDestroyInstance;
    FirPfnVkEnumeratePhysicalDevices               vkEnumeratePhysicalDevices;
    FirPfnVkGetPhysicalDeviceProperties            vkGetPhysicalDeviceProperties;
    FirPfnVkGetPhysicalDeviceQueueFamilyProperties vkGetPhysicalDeviceQueueFamilyProperties;
    FirPfnVkGetPhysicalDeviceMemoryProperties      vkGetPhysicalDeviceMemoryProperties;
    FirPfnVkGetPhysicalDeviceFormatProperties      vkGetPhysicalDeviceFormatProperties;
    FirPfnVkCreateDevice                           vkCreateDevice;
    FirPfnVkDestroyDevice                          vkDestroyDevice;
    FirPfnVkGetDeviceProcAddr                      vkGetDeviceProcAddr;
    FirPfnVkDestroySurfaceKHR                      vkDestroySurfaceKHR;
    FirPfnVkGetPhysicalDeviceSurfaceSupportKHR     vkGetPhysicalDeviceSurfaceSupportKHR;
    FirPfnVkGetPhysicalDeviceSurfaceCapabilitiesKHR vkGetPhysicalDeviceSurfaceCapabilitiesKHR;
    FirPfnVkGetPhysicalDeviceSurfaceFormatsKHR     vkGetPhysicalDeviceSurfaceFormatsKHR;
    FirPfnVkGetPhysicalDeviceSurfacePresentModesKHR vkGetPhysicalDeviceSurfacePresentModesKHR;

    FirPfnVkGetDeviceQueue             vkGetDeviceQueue;
    FirPfnVkDeviceWaitIdle             vkDeviceWaitIdle;
    FirPfnVkCreateSwapchainKHR         vkCreateSwapchainKHR;
    FirPfnVkDestroySwapchainKHR        vkDestroySwapchainKHR;
    FirPfnVkGetSwapchainImagesKHR      vkGetSwapchainImagesKHR;
    FirPfnVkAcquireNextImageKHR        vkAcquireNextImageKHR;
    FirPfnVkQueuePresentKHR            vkQueuePresentKHR;
    FirPfnVkCreateImage                vkCreateImage;
    FirPfnVkDestroyImage               vkDestroyImage;
    FirPfnVkGetImageMemoryRequirements vkGetImageMemoryRequirements;
    FirPfnVkBindImageMemory            vkBindImageMemory;
    FirPfnVkCreateImageView            vkCreateImageView;
    FirPfnVkDestroyImageView           vkDestroyImageView;
    FirPfnVkCreateRenderPass           vkCreateRenderPass;
    FirPfnVkDestroyRenderPass          vkDestroyRenderPass;
    FirPfnVkCreateFramebuffer          vkCreateFramebuffer;
    FirPfnVkDestroyFramebuffer         vkDestroyFramebuffer;
    FirPfnVkCreateShaderModule         vkCreateShaderModule;
    FirPfnVkDestroyShaderModule        vkDestroyShaderModule;
    FirPfnVkCreatePipelineLayout       vkCreatePipelineLayout;
    FirPfnVkDestroyPipelineLayout      vkDestroyPipelineLayout;
    FirPfnVkCreateGraphicsPipelines    vkCreateGraphicsPipelines;
    FirPfnVkDestroyPipeline            vkDestroyPipeline;
    FirPfnVkCreateCommandPool          vkCreateCommandPool;
    FirPfnVkDestroyCommandPool         vkDestroyCommandPool;
    FirPfnVkAllocateCommandBuffers     vkAllocateCommandBuffers;
    FirPfnVkResetCommandBuffer         vkResetCommandBuffer;
    FirPfnVkBeginCommandBuffer         vkBeginCommandBuffer;
    FirPfnVkEndCommandBuffer           vkEndCommandBuffer;
    FirPfnVkCreateSemaphore            vkCreateSemaphore;
    FirPfnVkDestroySemaphore           vkDestroySemaphore;
    FirPfnVkCreateFence                vkCreateFence;
    FirPfnVkDestroyFence               vkDestroyFence;
    FirPfnVkWaitForFences              vkWaitForFences;
    FirPfnVkResetFences                vkResetFences;
    FirPfnVkQueueSubmit                vkQueueSubmit;
    FirPfnVkCreateBuffer               vkCreateBuffer;
    FirPfnVkDestroyBuffer              vkDestroyBuffer;
    FirPfnVkGetBufferMemoryRequirements vkGetBufferMemoryRequirements;
    FirPfnVkAllocateMemory             vkAllocateMemory;
    FirPfnVkFreeMemory                 vkFreeMemory;
    FirPfnVkBindBufferMemory           vkBindBufferMemory;
    FirPfnVkMapMemory                  vkMapMemory;
    FirPfnVkUnmapMemory                vkUnmapMemory;
    FirPfnVkCmdBeginRenderPass         vkCmdBeginRenderPass;
    FirPfnVkCmdEndRenderPass           vkCmdEndRenderPass;
    FirPfnVkCmdBindPipeline            vkCmdBindPipeline;
    FirPfnVkCmdSetViewport             vkCmdSetViewport;
    FirPfnVkCmdSetScissor              vkCmdSetScissor;
    FirPfnVkCmdPushConstants           vkCmdPushConstants;
    FirPfnVkCmdBindVertexBuffers       vkCmdBindVertexBuffers;
    FirPfnVkCmdDraw                    vkCmdDraw;
    FirPfnVkCmdPipelineBarrier         vkCmdPipelineBarrier;
    FirPfnVkCmdCopyImageToBuffer       vkCmdCopyImageToBuffer;
    FirPfnVkCmdCopyBufferToImage       vkCmdCopyBufferToImage;
    FirPfnVkQueueWaitIdle              vkQueueWaitIdle;
    FirPfnVkFreeCommandBuffers         vkFreeCommandBuffers;
    FirPfnVkCreateSampler              vkCreateSampler;
    FirPfnVkDestroySampler             vkDestroySampler;
    FirPfnVkCreateDescriptorSetLayout  vkCreateDescriptorSetLayout;
    FirPfnVkDestroyDescriptorSetLayout vkDestroyDescriptorSetLayout;
    FirPfnVkCreateDescriptorPool       vkCreateDescriptorPool;
    FirPfnVkDestroyDescriptorPool      vkDestroyDescriptorPool;
    FirPfnVkAllocateDescriptorSets     vkAllocateDescriptorSets;
    FirPfnVkFreeDescriptorSets         vkFreeDescriptorSets;
    FirPfnVkUpdateDescriptorSets       vkUpdateDescriptorSets;
    FirPfnVkCmdBindDescriptorSets      vkCmdBindDescriptorSets;
    FirPfnVkCmdSetBlendConstants       vkCmdSetBlendConstants;
} FirVk3dState;

static FirVk3dState g_fir_vk3d;

/* Multi-light array (up to 4 directional lights; persists across fir_vk3d_open) */
static FirVk3dLight g_fir_vk3d_lights[4] = {
    { 1, { 0.35478791f, 0.86162778f, 0.35478791f }, { 1.0f, 1.0f, 1.0f }, 1.0f },
    { 0, { 0.0f, 1.0f, 0.0f }, { 1.0f, 1.0f, 1.0f }, 0.0f },
    { 0, { 0.0f, 1.0f, 0.0f }, { 1.0f, 1.0f, 1.0f }, 0.0f },
    { 0, { 0.0f, 1.0f, 0.0f }, { 1.0f, 1.0f, 1.0f }, 0.0f }
};

/* Loaded Wavefront .obj meshes (handles 1..64; works even headless before fir_vk3d_open) */
static FirVk3dMeshSlot g_fir_vk3d_meshes[FIR_VK3D_MAX_MESHES + 1];

/* Custom SPIR-V shader override buffers (persists across fir_vk3d_open) */
static uint32_t *g_fir_vk3d_custom_vert_spv  = NULL;
static size_t    g_fir_vk3d_custom_vert_size = 0;
static uint32_t *g_fir_vk3d_custom_frag_spv  = NULL;
static size_t    g_fir_vk3d_custom_frag_size = 0;

/* Atmospheric linear depth fog state (persists across fir_vk3d_open) */
static int   g_fir_vk3d_fog_enabled = 0;
static float g_fir_vk3d_fog_start   = 10.0f;
static float g_fir_vk3d_fog_end     = 50.0f;
static float g_fir_vk3d_fog_r       = 0.0f;
static float g_fir_vk3d_fog_g       = 0.0f;
static float g_fir_vk3d_fog_b       = 0.0f;

/* Material Blinn-Phong specular & alpha state (persists across fir_vk3d_open) */
static float g_fir_vk3d_mat_shininess = 32.0f;
static float g_fir_vk3d_mat_spec      = 0.0f;
static float g_fir_vk3d_mat_alpha     = 1.0f;

/* Camera FOV, procedural sky gradient, wireframe & backface culling state */
static float g_fir_vk3d_fov_deg     = 60.0f;
static int   g_fir_vk3d_sky_enabled = 0;
static float g_fir_vk3d_sky_top[3]  = { 0.043137f, 0.070588f, 0.141176f };
static float g_fir_vk3d_sky_hor[3]  = { 0.117647f, 0.160784f, 0.231373f };
static float g_fir_vk3d_sky_bot[3]  = { 0.035294f, 0.043137f, 0.062745f };
static int   g_fir_vk3d_wireframe   = 0;
static int   g_fir_vk3d_cull_mode   = 0;

static void fir_vk3d_apply_fog(
    float px, float py, float pz,
    float r, float g, float b,
    float *out_r, float *out_g, float *out_b
) {
    if (g_fir_vk3d_fog_enabled) {
        float camx = (float)((double)(int64_t)g_fir_vk3d.cam_x * 0.001);
        float camy = (float)((double)(int64_t)g_fir_vk3d.cam_y * 0.001);
        float camz = (float)((double)(int64_t)g_fir_vk3d.cam_z * 0.001);
        float dx = px - camx, dy = py - camy, dz = pz - camz;
        float dist = sqrtf(dx * dx + dy * dy + dz * dz);
        float f = 0.0f;
        if (g_fir_vk3d_fog_end > g_fir_vk3d_fog_start) {
            f = (dist - g_fir_vk3d_fog_start) / (g_fir_vk3d_fog_end - g_fir_vk3d_fog_start);
        } else {
            f = (dist >= g_fir_vk3d_fog_start) ? 1.0f : 0.0f;
        }
        if (f < 0.0f) f = 0.0f;
        if (f > 1.0f) f = 1.0f;
        float inv_f = 1.0f - f;
        r = r * inv_f + g_fir_vk3d_fog_r * f;
        g = g * inv_f + g_fir_vk3d_fog_g * f;
        b = b * inv_f + g_fir_vk3d_fog_b * f;
    }
    *out_r = r;
    *out_g = g;
    *out_b = b;
}

static void fir_vk3d_shade_vertex(
    float px, float py, float pz,
    float nx, float ny, float nz,
    float br, float bg, float bb,
    float *out_r, float *out_g, float *out_b
) {
    float lr = 0.22f, lg = 0.22f, lb = 0.22f;
    float sr = 0.0f,  sg = 0.0f,  sb = 0.0f;
    int do_spec = (g_fir_vk3d_mat_spec > 0.0001f);
    float vx = 0.0f, vy = 0.0f, vz = 1.0f;
    if (do_spec) {
        float camx = (float)((double)(int64_t)g_fir_vk3d.cam_x * 0.001);
        float camy = (float)((double)(int64_t)g_fir_vk3d.cam_y * 0.001);
        float camz = (float)((double)(int64_t)g_fir_vk3d.cam_z * 0.001);
        float dx = camx - px, dy = camy - py, dz = camz - pz;
        float vlen = sqrtf(dx * dx + dy * dy + dz * dz);
        if (vlen > 1e-6f) {
            float inv_v = 1.0f / vlen;
            vx = dx * inv_v;
            vy = dy * inv_v;
            vz = dz * inv_v;
        }
    }
    for (int i = 0; i < 4; i++) {
        if (!g_fir_vk3d_lights[i].active) continue;
        float ldx = g_fir_vk3d_lights[i].dir[0];
        float ldy = g_fir_vk3d_lights[i].dir[1];
        float ldz = g_fir_vk3d_lights[i].dir[2];
        float d = nx * ldx + ny * ldy + nz * ldz;
        if (d > 0.0f) {
            float w = d * 0.78f * g_fir_vk3d_lights[i].intensity;
            lr += g_fir_vk3d_lights[i].color[0] * w;
            lg += g_fir_vk3d_lights[i].color[1] * w;
            lb += g_fir_vk3d_lights[i].color[2] * w;
            if (do_spec) {
                float hx = ldx + vx, hy = ldy + vy, hz = ldz + vz;
                float hlen = sqrtf(hx * hx + hy * hy + hz * hz);
                if (hlen > 1e-6f) {
                    float ndoth = (nx * hx + ny * hy + nz * hz) / hlen;
                    if (ndoth > 0.0f) {
                        float sp = powf(ndoth, g_fir_vk3d_mat_shininess)
                                 * g_fir_vk3d_mat_spec * g_fir_vk3d_lights[i].intensity;
                        sr += g_fir_vk3d_lights[i].color[0] * sp;
                        sg += g_fir_vk3d_lights[i].color[1] * sp;
                        sb += g_fir_vk3d_lights[i].color[2] * sp;
                    }
                }
            }
        }
    }
    float r = br * lr + sr, g = bg * lg + sg, b = bb * lb + sb;
    if (r > 1.0f) r = 1.0f;
    if (g > 1.0f) g = 1.0f;
    if (b > 1.0f) b = 1.0f;
    fir_vk3d_apply_fog(px, py, pz, r, g, b, out_r, out_g, out_b);
}

static void fir_vk3d_record_batch(uint32_t first_vert, uint32_t added_verts) {
    if (added_verts == 0U) return;
    float cur_alpha = g_fir_vk3d_mat_alpha;
    if (g_fir_vk3d.batch_count > 0U) {
        FirVk3dBatch *last = &g_fir_vk3d.batches[g_fir_vk3d.batch_count - 1U];
        if (last->tex_handle == g_fir_vk3d.cur_tex &&
            last->blend == g_fir_vk3d.cur_blend &&
            fabsf(last->alpha - cur_alpha) < 1e-4f &&
            last->first_vert + last->vert_count == first_vert) {
            last->vert_count += added_verts;
            return;
        }
    }
    if (g_fir_vk3d.batch_count < FIR_VK3D_MAX_BATCHES) {
        FirVk3dBatch *b = &g_fir_vk3d.batches[g_fir_vk3d.batch_count++];
        b->first_vert = first_vert;
        b->vert_count = added_verts;
        b->tex_handle = g_fir_vk3d.cur_tex;
        b->blend      = g_fir_vk3d.cur_blend;
        b->alpha      = cur_alpha;
    }
}

static void fir_vk3d_record_hud_batch(
    uint32_t first_vert, uint32_t added_verts, int32_t tex_handle, uint8_t blend
) {
    if (added_verts == 0U) return;
    if (g_fir_vk3d.hud_batch_count > 0U) {
        FirVk3dBatch *last = &g_fir_vk3d.hud_batches[g_fir_vk3d.hud_batch_count - 1U];
        if (last->tex_handle == tex_handle &&
            last->blend == blend &&
            last->first_vert + last->vert_count == first_vert) {
            last->vert_count += added_verts;
            return;
        }
    }
    if (g_fir_vk3d.hud_batch_count < FIR_VK3D_MAX_HUD_BATCHES) {
        FirVk3dBatch *b = &g_fir_vk3d.hud_batches[g_fir_vk3d.hud_batch_count++];
        b->first_vert = first_vert;
        b->vert_count = added_verts;
        b->tex_handle = tex_handle;
        b->blend      = blend;
        b->alpha      = 1.0f;
    }
}

static void fir_vk3d_free_tex_slot(FirVk3dTexSlot *slot) {
    if (!slot || !slot->used) return;
    if (g_fir_vk3d.device) {
        if (slot->desc_set && g_fir_vk3d.desc_pool && g_fir_vk3d.vkFreeDescriptorSets) {
            g_fir_vk3d.vkFreeDescriptorSets(g_fir_vk3d.device, g_fir_vk3d.desc_pool, 1, &slot->desc_set);
        }
        if (slot->sampler && g_fir_vk3d.vkDestroySampler) {
            g_fir_vk3d.vkDestroySampler(g_fir_vk3d.device, slot->sampler, NULL);
        }
        if (slot->view && g_fir_vk3d.vkDestroyImageView) {
            g_fir_vk3d.vkDestroyImageView(g_fir_vk3d.device, slot->view, NULL);
        }
        if (slot->image && g_fir_vk3d.vkDestroyImage) {
            g_fir_vk3d.vkDestroyImage(g_fir_vk3d.device, slot->image, NULL);
        }
        if (slot->mem && g_fir_vk3d.vkFreeMemory) {
            g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, slot->mem, NULL);
        }
    }
    memset(slot, 0, sizeof(*slot));
}

static void fir_vk3d_free_all_meshes(void) {
    for (int i = 1; i <= FIR_VK3D_MAX_MESHES; i++) {
        if (g_fir_vk3d_meshes[i].used) {
            free(g_fir_vk3d_meshes[i].tris);
            memset(&g_fir_vk3d_meshes[i], 0, sizeof(g_fir_vk3d_meshes[i]));
        }
    }
}

static int fir_vk3d_find_mem_type(uint32_t type_bits, FirVkFlags required) {
    uint32_t n = g_fir_vk3d.mem_props.memoryTypeCount;
    if (n > 32U) n = 32U;
    for (uint32_t i = 0; i < n; i++) {
        if ((type_bits & (1U << i)) &&
            (g_fir_vk3d.mem_props.memoryTypes[i].propertyFlags & required) == required) {
            return (int)i;
        }
    }
    return -1;
}

static void fir_vk3d_destroy_swapchain_objs(void) {
    if (!g_fir_vk3d.device) return;
    for (uint32_t i = 0; i < g_fir_vk3d.swap_img_count; i++) {
        if (g_fir_vk3d.framebuffers[i] && g_fir_vk3d.vkDestroyFramebuffer) {
            g_fir_vk3d.vkDestroyFramebuffer(g_fir_vk3d.device, g_fir_vk3d.framebuffers[i], NULL);
            g_fir_vk3d.framebuffers[i] = 0;
        }
    }
    if (g_fir_vk3d.depth_view && g_fir_vk3d.vkDestroyImageView) {
        g_fir_vk3d.vkDestroyImageView(g_fir_vk3d.device, g_fir_vk3d.depth_view, NULL);
        g_fir_vk3d.depth_view = 0;
    }
    if (g_fir_vk3d.depth_img && g_fir_vk3d.vkDestroyImage) {
        g_fir_vk3d.vkDestroyImage(g_fir_vk3d.device, g_fir_vk3d.depth_img, NULL);
        g_fir_vk3d.depth_img = 0;
    }
    if (g_fir_vk3d.depth_mem && g_fir_vk3d.vkFreeMemory) {
        g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, g_fir_vk3d.depth_mem, NULL);
        g_fir_vk3d.depth_mem = 0;
    }
    for (uint32_t i = 0; i < g_fir_vk3d.swap_img_count; i++) {
        if (g_fir_vk3d.swap_views[i] && g_fir_vk3d.vkDestroyImageView) {
            g_fir_vk3d.vkDestroyImageView(g_fir_vk3d.device, g_fir_vk3d.swap_views[i], NULL);
            g_fir_vk3d.swap_views[i] = 0;
        }
        g_fir_vk3d.swap_imgs[i] = 0;
    }
    g_fir_vk3d.swap_img_count = 0;
    if (g_fir_vk3d.swapchain && g_fir_vk3d.vkDestroySwapchainKHR) {
        g_fir_vk3d.vkDestroySwapchainKHR(g_fir_vk3d.device, g_fir_vk3d.swapchain, NULL);
        g_fir_vk3d.swapchain = 0;
    }
}

static void fir_vk3d_cleanup(void) {
    if (g_fir_vk3d.device && g_fir_vk3d.vkDeviceWaitIdle) {
        g_fir_vk3d.vkDeviceWaitIdle(g_fir_vk3d.device);
    }
    if (g_fir_vk3d.device) {
        for (int i = 0; i <= FIR_VK3D_MAX_TEXTURES; i++) {
            fir_vk3d_free_tex_slot(&g_fir_vk3d.textures[i]);
        }
        if (g_fir_vk3d.desc_pool && g_fir_vk3d.vkDestroyDescriptorPool) {
            g_fir_vk3d.vkDestroyDescriptorPool(g_fir_vk3d.device, g_fir_vk3d.desc_pool, NULL);
        }
        if (g_fir_vk3d.desc_layout && g_fir_vk3d.vkDestroyDescriptorSetLayout) {
            g_fir_vk3d.vkDestroyDescriptorSetLayout(g_fir_vk3d.device, g_fir_vk3d.desc_layout, NULL);
        }
        if (g_fir_vk3d.in_flight_fence && g_fir_vk3d.vkDestroyFence) {
            g_fir_vk3d.vkDestroyFence(g_fir_vk3d.device, g_fir_vk3d.in_flight_fence, NULL);
        }
        if (g_fir_vk3d.render_done_sem && g_fir_vk3d.vkDestroySemaphore) {
            g_fir_vk3d.vkDestroySemaphore(g_fir_vk3d.device, g_fir_vk3d.render_done_sem, NULL);
        }
        if (g_fir_vk3d.img_avail_sem && g_fir_vk3d.vkDestroySemaphore) {
            g_fir_vk3d.vkDestroySemaphore(g_fir_vk3d.device, g_fir_vk3d.img_avail_sem, NULL);
        }
        if (g_fir_vk3d.cmd_pool && g_fir_vk3d.vkDestroyCommandPool) {
            g_fir_vk3d.vkDestroyCommandPool(g_fir_vk3d.device, g_fir_vk3d.cmd_pool, NULL);
        }
        if (g_fir_vk3d.vb_ptr && g_fir_vk3d.vb_mem && g_fir_vk3d.vkUnmapMemory) {
            g_fir_vk3d.vkUnmapMemory(g_fir_vk3d.device, g_fir_vk3d.vb_mem);
        }
        if (g_fir_vk3d.vb_buf && g_fir_vk3d.vkDestroyBuffer) {
            g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, g_fir_vk3d.vb_buf, NULL);
        }
        if (g_fir_vk3d.vb_mem && g_fir_vk3d.vkFreeMemory) {
            g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, g_fir_vk3d.vb_mem, NULL);
        }
        if (g_fir_vk3d.pipeline_blend_const && g_fir_vk3d.vkDestroyPipeline) {
            g_fir_vk3d.vkDestroyPipeline(g_fir_vk3d.device, g_fir_vk3d.pipeline_blend_const, NULL);
        }
        if (g_fir_vk3d.pipeline_blend && g_fir_vk3d.vkDestroyPipeline) {
            g_fir_vk3d.vkDestroyPipeline(g_fir_vk3d.device, g_fir_vk3d.pipeline_blend, NULL);
        }
        if (g_fir_vk3d.pipeline && g_fir_vk3d.vkDestroyPipeline) {
            g_fir_vk3d.vkDestroyPipeline(g_fir_vk3d.device, g_fir_vk3d.pipeline, NULL);
        }
        if (g_fir_vk3d.pipe_layout && g_fir_vk3d.vkDestroyPipelineLayout) {
            g_fir_vk3d.vkDestroyPipelineLayout(g_fir_vk3d.device, g_fir_vk3d.pipe_layout, NULL);
        }
        if (g_fir_vk3d.frag_mod && g_fir_vk3d.vkDestroyShaderModule) {
            g_fir_vk3d.vkDestroyShaderModule(g_fir_vk3d.device, g_fir_vk3d.frag_mod, NULL);
        }
        if (g_fir_vk3d.vert_mod && g_fir_vk3d.vkDestroyShaderModule) {
            g_fir_vk3d.vkDestroyShaderModule(g_fir_vk3d.device, g_fir_vk3d.vert_mod, NULL);
        }
        fir_vk3d_destroy_swapchain_objs();
        if (g_fir_vk3d.render_pass && g_fir_vk3d.vkDestroyRenderPass) {
            g_fir_vk3d.vkDestroyRenderPass(g_fir_vk3d.device, g_fir_vk3d.render_pass, NULL);
        }
        if (g_fir_vk3d.vkDestroyDevice) {
            g_fir_vk3d.vkDestroyDevice(g_fir_vk3d.device, NULL);
        }
    }
    if (g_fir_vk3d.surface && g_fir_vk3d.instance && g_fir_vk3d.vkDestroySurfaceKHR) {
        g_fir_vk3d.vkDestroySurfaceKHR(g_fir_vk3d.instance, g_fir_vk3d.surface, NULL);
    }
    if (g_fir_vk3d.instance && g_fir_vk3d.vkDestroyInstance) {
        g_fir_vk3d.vkDestroyInstance(g_fir_vk3d.instance, NULL);
    }
    if (g_fir_vk3d.sdl_win && g_fir_vk3d.sdl_destroy_win) {
        g_fir_vk3d.sdl_destroy_win(g_fir_vk3d.sdl_win);
    }
    if (g_fir_vk3d.sdl_inited && g_fir_vk3d.sdl_quit) {
        g_fir_vk3d.sdl_quit();
        g_fir_vk3d.sdl_inited = 0;
    }
    if (g_fir_vk3d.vk_lib) {
        fir_vk_close_lib(g_fir_vk3d.vk_lib);
    }
    if (g_fir_vk3d.sdl_lib) {
        fir_vk_close_lib(g_fir_vk3d.sdl_lib);
    }
    memset(&g_fir_vk3d, 0, sizeof(g_fir_vk3d));
}

static void fir_vk3d_mat4_mul(float out[16], const float a[16], const float b[16]) {
    float r[16];
    for (int c = 0; c < 4; c++) {
        for (int row = 0; row < 4; row++) {
            r[c * 4 + row] =
                a[0 * 4 + row] * b[c * 4 + 0] +
                a[1 * 4 + row] * b[c * 4 + 1] +
                a[2 * 4 + row] * b[c * 4 + 2] +
                a[3 * 4 + row] * b[c * 4 + 3];
        }
    }
    memcpy(out, r, sizeof(r));
}

static void fir_vk3d_update_proj_mvp(void) {
    if (!g_fir_vk3d.initialized) return;

    /* Vulkan clip-space perspective matrix: Y-flipped, Z in [0, 1] */
    float aspect = (g_fir_vk3d.swap_h > 0U)
        ? ((float)g_fir_vk3d.swap_w / (float)g_fir_vk3d.swap_h)
        : 1.6f;
    const double deg2rad = 3.14159265358979323846 / 180.0;
    float half_rad = (float)((double)g_fir_vk3d_fov_deg * 0.5 * deg2rad);
    float t = tanf(half_rad);
    float f = (t > 1e-4f) ? (1.0f / t) : 1.7320508f;
    float zn = 0.1f;
    float zf = 200.0f;

    float proj[16];
    memset(proj, 0, sizeof(proj));
    proj[0]  = f / aspect;
    proj[5]  = -f;
    proj[10] = zf / (zn - zf);
    proj[11] = -1.0f;
    proj[14] = (zn * zf) / (zn - zf);

    fir_vk3d_mat4_mul(g_fir_vk3d.mvp, proj, g_fir_vk3d.view);
}

uint64_t fir_vk3d_camera(uint64_t x, uint64_t y, uint64_t z, uint64_t yaw, uint64_t pitch) {
    if (!g_fir_vk3d.initialized) return 0ULL;

    g_fir_vk3d.cam_x = x;
    g_fir_vk3d.cam_y = y;
    g_fir_vk3d.cam_z = z;
    g_fir_vk3d.cam_yaw = yaw;
    g_fir_vk3d.cam_pitch = pitch;

    float cx = (float)((double)(int64_t)x * 0.001);
    float cy = (float)((double)(int64_t)y * 0.001);
    float cz = (float)((double)(int64_t)z * 0.001);

    double yaw_deg   = (double)(int64_t)yaw * 0.001;
    double pitch_deg = (double)(int64_t)pitch * 0.001;
    if (pitch_deg > 85.0)  pitch_deg = 85.0;
    if (pitch_deg < -85.0) pitch_deg = -85.0;

    const double deg2rad = 3.14159265358979323846 / 180.0;
    float yr = (float)(yaw_deg * deg2rad);
    float pr = (float)(pitch_deg * deg2rad);

    float cyaw = cosf(yr), syaw = sinf(yr);
    float cp   = cosf(pr), sp   = sinf(pr);

    /* View = R_x(-pitch) * R_y(yaw) * T(-cam) in column-major order */
    float rx[16] = {
        1.0f,  0.0f, 0.0f, 0.0f,
        0.0f,    cp,  -sp, 0.0f,
        0.0f,    sp,   cp, 0.0f,
        0.0f,  0.0f, 0.0f, 1.0f
    };
    float ry[16] = {
         cyaw, 0.0f, -syaw, 0.0f,
         0.0f, 1.0f,  0.0f, 0.0f,
         syaw, 0.0f,  cyaw, 0.0f,
         0.0f, 0.0f,  0.0f, 1.0f
    };
    float tr[16] = {
        1.0f, 0.0f, 0.0f, 0.0f,
        0.0f, 1.0f, 0.0f, 0.0f,
        0.0f, 0.0f, 1.0f, 0.0f,
         -cx,  -cy,  -cz, 1.0f
    };
    float rxy[16], view[16];
    fir_vk3d_mat4_mul(rxy, rx, ry);
    fir_vk3d_mat4_mul(view, rxy, tr);

    memcpy(g_fir_vk3d.view, view, sizeof(view));
    g_fir_vk3d.has_view = 1;
    fir_vk3d_update_proj_mvp();
    return 1ULL;
}

int64_t fir_vk3d_fov(int64_t deg) {
    if (deg < 30) deg = 30;
    if (deg > 120) deg = 120;
    g_fir_vk3d_fov_deg = (float)deg;
    if (g_fir_vk3d.initialized && g_fir_vk3d.has_view) {
        fir_vk3d_update_proj_mvp();
    }
    return 1;
}

int64_t fir_vk3d_look_at(
    int64_t ex, int64_t ey, int64_t ez,
    int64_t tx, int64_t ty, int64_t tz
) {
    if (!g_fir_vk3d.initialized) return 0;

    g_fir_vk3d.cam_x = (uint64_t)ex;
    g_fir_vk3d.cam_y = (uint64_t)ey;
    g_fir_vk3d.cam_z = (uint64_t)ez;

    float eye_x = (float)((double)ex * 0.001);
    float eye_y = (float)((double)ey * 0.001);
    float eye_z = (float)((double)ez * 0.001);
    float tgt_x = (float)((double)tx * 0.001);
    float tgt_y = (float)((double)ty * 0.001);
    float tgt_z = (float)((double)tz * 0.001);

    float fx = tgt_x - eye_x;
    float fy = tgt_y - eye_y;
    float fz = tgt_z - eye_z;
    float flen = sqrtf(fx * fx + fy * fy + fz * fz);
    if (flen > 1e-6f) {
        float inv_f = 1.0f / flen;
        fx *= inv_f;
        fy *= inv_f;
        fz *= inv_f;
    } else {
        fx = 0.0f; fy = 0.0f; fz = -1.0f;
    }

    /* World up = (0, 1, 0), fallback to (0, 0, 1) when looking straight up/down */
    float upx = 0.0f, upy = 1.0f, upz = 0.0f;
    if (fabsf(fy) > 0.999f) {
        upx = 0.0f; upy = 0.0f; upz = 1.0f;
    }

    /* Right vector s = normalize(cross(f, up)) */
    float sx = fy * upz - fz * upy;
    float sy = fz * upx - fx * upz;
    float sz = fx * upy - fy * upx;
    float slen = sqrtf(sx * sx + sy * sy + sz * sz);
    if (slen > 1e-6f) {
        float inv_s = 1.0f / slen;
        sx *= inv_s;
        sy *= inv_s;
        sz *= inv_s;
    } else {
        sx = 1.0f; sy = 0.0f; sz = 0.0f;
    }

    /* Camera true up u = cross(s, f) */
    float ux = sy * fz - sz * fy;
    float uy = sz * fx - sx * fz;
    float uz = sx * fy - sy * fx;

    /* Right-handed Vulkan view matrix (column-major) */
    float view[16];
    view[0]  = sx;  view[1]  = ux;  view[2]  = -fx; view[3]  = 0.0f;
    view[4]  = sy;  view[5]  = uy;  view[6]  = -fy; view[7]  = 0.0f;
    view[8]  = sz;  view[9]  = uz;  view[10] = -fz; view[11] = 0.0f;
    view[12] = -(sx * eye_x + sy * eye_y + sz * eye_z);
    view[13] = -(ux * eye_x + uy * eye_y + uz * eye_z);
    view[14] =  (fx * eye_x + fy * eye_y + fz * eye_z);
    view[15] = 1.0f;

    memcpy(g_fir_vk3d.view, view, sizeof(view));
    g_fir_vk3d.has_view = 1;
    fir_vk3d_update_proj_mvp();
    return 1;
}

static int fir_vk3d_create_swapchain_objs(uint32_t req_w, uint32_t req_h) {
    FirVkSurfaceCapabilitiesKHR caps;
    memset(&caps, 0, sizeof(caps));
    if (g_fir_vk3d.vkGetPhysicalDeviceSurfaceCapabilitiesKHR(
            g_fir_vk3d.phys_dev, g_fir_vk3d.surface, &caps) != FIR_VK_SUCCESS) {
        return 0;
    }

    uint32_t sw = req_w, sh = req_h;
    if (caps.currentExtent.width != 0xFFFFFFFFU) {
        sw = caps.currentExtent.width;
        sh = caps.currentExtent.height;
    } else {
        if (sw < caps.minImageExtent.width)  sw = caps.minImageExtent.width;
        if (sw > caps.maxImageExtent.width)  sw = caps.maxImageExtent.width;
        if (sh < caps.minImageExtent.height) sh = caps.minImageExtent.height;
        if (sh > caps.maxImageExtent.height) sh = caps.maxImageExtent.height;
    }
    if (sw == 0U || sh == 0U) {
        return 0; /* Minimized or zero-sized window */
    }
    g_fir_vk3d.swap_w = sw;
    g_fir_vk3d.swap_h = sh;
    g_fir_vk3d.cur_w  = sw;
    g_fir_vk3d.cur_h  = sh;

    uint32_t img_count = caps.minImageCount + 1U;
    if (caps.maxImageCount > 0U && img_count > caps.maxImageCount) {
        img_count = caps.maxImageCount;
    }
    if (img_count > FIR_VK3D_MAX_SWAP_IMGS) img_count = FIR_VK3D_MAX_SWAP_IMGS;

    FirVkFlags swap_usage = FIR_VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
    g_fir_vk3d.can_transfer_src = 0;
    if (caps.supportedUsageFlags & FIR_VK_IMAGE_USAGE_TRANSFER_SRC_BIT) {
        swap_usage |= FIR_VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
        g_fir_vk3d.can_transfer_src = 1;
    }

    uint32_t qf_indices[2] = { g_fir_vk3d.graphics_qf, g_fir_vk3d.present_qf };
    FirVkSwapchainCreateInfoKHR sc_ci;
    memset(&sc_ci, 0, sizeof(sc_ci));
    sc_ci.sType = FIR_VK_STYPE_SWAPCHAIN_CREATE_INFO_KHR;
    sc_ci.surface = g_fir_vk3d.surface;
    sc_ci.minImageCount = img_count;
    sc_ci.imageFormat = g_fir_vk3d.swap_format;
    sc_ci.imageColorSpace = g_fir_vk3d.swap_color_space;
    sc_ci.imageExtent.width = sw;
    sc_ci.imageExtent.height = sh;
    sc_ci.imageArrayLayers = 1;
    sc_ci.imageUsage = swap_usage;
    if (g_fir_vk3d.graphics_qf != g_fir_vk3d.present_qf) {
        sc_ci.imageSharingMode = FIR_VK_SHARING_MODE_CONCURRENT;
        sc_ci.queueFamilyIndexCount = 2;
        sc_ci.pQueueFamilyIndices = qf_indices;
    } else {
        sc_ci.imageSharingMode = FIR_VK_SHARING_MODE_EXCLUSIVE;
    }
    sc_ci.preTransform = caps.currentTransform;
    sc_ci.compositeAlpha = FIR_VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
    sc_ci.presentMode = FIR_VK_PRESENT_MODE_FIFO_KHR;
    sc_ci.clipped = 1U;

    if (g_fir_vk3d.vkCreateSwapchainKHR(g_fir_vk3d.device, &sc_ci, NULL, &g_fir_vk3d.swapchain) != FIR_VK_SUCCESS) {
        return 0;
    }

    uint32_t actual_imgs = 0;
    g_fir_vk3d.vkGetSwapchainImagesKHR(g_fir_vk3d.device, g_fir_vk3d.swapchain, &actual_imgs, NULL);
    if (actual_imgs == 0 || actual_imgs > FIR_VK3D_MAX_SWAP_IMGS) {
        fir_vk3d_destroy_swapchain_objs();
        return 0;
    }
    g_fir_vk3d.vkGetSwapchainImagesKHR(g_fir_vk3d.device, g_fir_vk3d.swapchain, &actual_imgs, g_fir_vk3d.swap_imgs);
    g_fir_vk3d.swap_img_count = actual_imgs;

    for (uint32_t i = 0; i < actual_imgs; i++) {
        FirVkImageViewCreateInfo iv_ci;
        memset(&iv_ci, 0, sizeof(iv_ci));
        iv_ci.sType = FIR_VK_STYPE_IMAGE_VIEW_CREATE_INFO;
        iv_ci.image = g_fir_vk3d.swap_imgs[i];
        iv_ci.viewType = FIR_VK_IMAGE_VIEW_TYPE_2D;
        iv_ci.format = g_fir_vk3d.swap_format;
        iv_ci.subresourceRange.aspectMask = FIR_VK_IMAGE_ASPECT_COLOR_BIT;
        iv_ci.subresourceRange.levelCount = 1;
        iv_ci.subresourceRange.layerCount = 1;
        if (g_fir_vk3d.vkCreateImageView(g_fir_vk3d.device, &iv_ci, NULL, &g_fir_vk3d.swap_views[i]) != FIR_VK_SUCCESS) {
            fir_vk3d_destroy_swapchain_objs();
            return 0;
        }
    }

    FirVkImageCreateInfo di_ci;
    memset(&di_ci, 0, sizeof(di_ci));
    di_ci.sType = FIR_VK_STYPE_IMAGE_CREATE_INFO;
    di_ci.imageType = FIR_VK_IMAGE_TYPE_2D;
    di_ci.format = g_fir_vk3d.depth_format;
    di_ci.extent.width = sw;
    di_ci.extent.height = sh;
    di_ci.extent.depth = 1;
    di_ci.mipLevels = 1;
    di_ci.arrayLayers = 1;
    di_ci.samples = FIR_VK_SAMPLE_COUNT_1_BIT;
    di_ci.tiling = FIR_VK_IMAGE_TILING_OPTIMAL;
    di_ci.usage = FIR_VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT;
    di_ci.sharingMode = FIR_VK_SHARING_MODE_EXCLUSIVE;
    di_ci.initialLayout = FIR_VK_IMAGE_LAYOUT_UNDEFINED;

    if (g_fir_vk3d.vkCreateImage(g_fir_vk3d.device, &di_ci, NULL, &g_fir_vk3d.depth_img) != FIR_VK_SUCCESS) {
        fir_vk3d_destroy_swapchain_objs();
        return 0;
    }

    FirVkMemoryRequirements dreq;
    memset(&dreq, 0, sizeof(dreq));
    g_fir_vk3d.vkGetImageMemoryRequirements(g_fir_vk3d.device, g_fir_vk3d.depth_img, &dreq);
    int dmem_idx = fir_vk3d_find_mem_type(dreq.memoryTypeBits, FIR_VK_MEM_PROP_DEVICE_LOCAL_BIT);
    if (dmem_idx < 0) dmem_idx = fir_vk3d_find_mem_type(dreq.memoryTypeBits, 0U);
    if (dmem_idx < 0) {
        fir_vk3d_destroy_swapchain_objs();
        return 0;
    }
    FirVkMemoryAllocateInfo dmai;
    memset(&dmai, 0, sizeof(dmai));
    dmai.sType = FIR_VK_STYPE_MEMORY_ALLOCATE_INFO;
    dmai.allocationSize = dreq.size;
    dmai.memoryTypeIndex = (uint32_t)dmem_idx;
    if (g_fir_vk3d.vkAllocateMemory(g_fir_vk3d.device, &dmai, NULL, &g_fir_vk3d.depth_mem) != FIR_VK_SUCCESS ||
        g_fir_vk3d.vkBindImageMemory(g_fir_vk3d.device, g_fir_vk3d.depth_img, g_fir_vk3d.depth_mem, 0) != FIR_VK_SUCCESS) {
        fir_vk3d_destroy_swapchain_objs();
        return 0;
    }

    FirVkImageViewCreateInfo div_ci;
    memset(&div_ci, 0, sizeof(div_ci));
    div_ci.sType = FIR_VK_STYPE_IMAGE_VIEW_CREATE_INFO;
    div_ci.image = g_fir_vk3d.depth_img;
    div_ci.viewType = FIR_VK_IMAGE_VIEW_TYPE_2D;
    div_ci.format = g_fir_vk3d.depth_format;
    div_ci.subresourceRange.aspectMask = FIR_VK_IMAGE_ASPECT_DEPTH_BIT;
    div_ci.subresourceRange.levelCount = 1;
    div_ci.subresourceRange.layerCount = 1;
    if (g_fir_vk3d.vkCreateImageView(g_fir_vk3d.device, &div_ci, NULL, &g_fir_vk3d.depth_view) != FIR_VK_SUCCESS) {
        fir_vk3d_destroy_swapchain_objs();
        return 0;
    }

    for (uint32_t i = 0; i < actual_imgs; i++) {
        FirVkImageView fb_atts[2] = { g_fir_vk3d.swap_views[i], g_fir_vk3d.depth_view };
        FirVkFramebufferCreateInfo fb_ci;
        memset(&fb_ci, 0, sizeof(fb_ci));
        fb_ci.sType = FIR_VK_STYPE_FRAMEBUFFER_CREATE_INFO;
        fb_ci.renderPass = g_fir_vk3d.render_pass;
        fb_ci.attachmentCount = 2;
        fb_ci.pAttachments = fb_atts;
        fb_ci.width = sw;
        fb_ci.height = sh;
        fb_ci.layers = 1;
        if (g_fir_vk3d.vkCreateFramebuffer(g_fir_vk3d.device, &fb_ci, NULL, &g_fir_vk3d.framebuffers[i]) != FIR_VK_SUCCESS) {
            fir_vk3d_destroy_swapchain_objs();
            return 0;
        }
    }
    return 1;
}

static int fir_vk3d_recreate_swapchain(void) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.device) return 0;
    FirVkSurfaceCapabilitiesKHR caps;
    memset(&caps, 0, sizeof(caps));
    if (g_fir_vk3d.vkGetPhysicalDeviceSurfaceCapabilitiesKHR(
            g_fir_vk3d.phys_dev, g_fir_vk3d.surface, &caps) != FIR_VK_SUCCESS) {
        return 0;
    }
    if (caps.currentExtent.width == 0U || caps.currentExtent.height == 0U) {
        return 0; /* Minimized: skip until non-zero */
    }
    g_fir_vk3d.vkDeviceWaitIdle(g_fir_vk3d.device);
    fir_vk3d_destroy_swapchain_objs();
    uint32_t rw = g_fir_vk3d.cur_w > 0U ? g_fir_vk3d.cur_w : g_fir_vk3d.swap_w;
    uint32_t rh = g_fir_vk3d.cur_h > 0U ? g_fir_vk3d.cur_h : g_fir_vk3d.swap_h;
    if (!fir_vk3d_create_swapchain_objs(rw, rh)) {
        return 0;
    }
    g_fir_vk3d.need_recreate = 0;
    /* Recompute projection matrix with new aspect ratio */
    if (g_fir_vk3d.has_view) {
        fir_vk3d_update_proj_mvp();
    } else {
        fir_vk3d_camera(g_fir_vk3d.cam_x, g_fir_vk3d.cam_y, g_fir_vk3d.cam_z,
                        g_fir_vk3d.cam_yaw, g_fir_vk3d.cam_pitch);
    }
    return 1;
}

static int fir_vk3d_upload_rgba_texture(uint32_t w, uint32_t h, const uint8_t *rgba, FirVk3dTexSlot *slot) {
    if (!g_fir_vk3d.device || !g_fir_vk3d.cmd_pool || !g_fir_vk3d.desc_pool || !g_fir_vk3d.desc_layout) {
        return 0;
    }
    if (w == 0U || h == 0U || w > 2048U || h > 2048U || !rgba || !slot) return 0;
    memset(slot, 0, sizeof(*slot));

    FirVkDeviceSize img_bytes = (FirVkDeviceSize)w * (FirVkDeviceSize)h * 4ULL;
    FirVkBuffer stg_buf = 0;
    FirVkDeviceMemory stg_mem = 0;

    FirVkBufferCreateInfo bci;
    memset(&bci, 0, sizeof(bci));
    bci.sType = FIR_VK_STYPE_BUFFER_CREATE_INFO;
    bci.size = img_bytes;
    bci.usage = FIR_VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
    bci.sharingMode = FIR_VK_SHARING_MODE_EXCLUSIVE;
    if (g_fir_vk3d.vkCreateBuffer(g_fir_vk3d.device, &bci, NULL, &stg_buf) != FIR_VK_SUCCESS) {
        return 0;
    }

    FirVkMemoryRequirements sreq;
    memset(&sreq, 0, sizeof(sreq));
    g_fir_vk3d.vkGetBufferMemoryRequirements(g_fir_vk3d.device, stg_buf, &sreq);
    int smi = fir_vk3d_find_mem_type(
        sreq.memoryTypeBits,
        FIR_VK_MEM_PROP_HOST_VISIBLE_BIT | FIR_VK_MEM_PROP_HOST_COHERENT_BIT);
    if (smi < 0) {
        g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
        return 0;
    }
    FirVkMemoryAllocateInfo smai;
    memset(&smai, 0, sizeof(smai));
    smai.sType = FIR_VK_STYPE_MEMORY_ALLOCATE_INFO;
    smai.allocationSize = sreq.size;
    smai.memoryTypeIndex = (uint32_t)smi;
    if (g_fir_vk3d.vkAllocateMemory(g_fir_vk3d.device, &smai, NULL, &stg_mem) != FIR_VK_SUCCESS ||
        g_fir_vk3d.vkBindBufferMemory(g_fir_vk3d.device, stg_buf, stg_mem, 0) != FIR_VK_SUCCESS) {
        if (stg_mem) g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);
        g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
        return 0;
    }
    void *mapped = NULL;
    if (g_fir_vk3d.vkMapMemory(g_fir_vk3d.device, stg_mem, 0, img_bytes, 0, &mapped) != FIR_VK_SUCCESS || !mapped) {
        g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);
        g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
        return 0;
    }
    memcpy(mapped, rgba, (size_t)img_bytes);
    g_fir_vk3d.vkUnmapMemory(g_fir_vk3d.device, stg_mem);

    FirVkImageCreateInfo ici;
    memset(&ici, 0, sizeof(ici));
    ici.sType = FIR_VK_STYPE_IMAGE_CREATE_INFO;
    ici.imageType = FIR_VK_IMAGE_TYPE_2D;
    ici.format = FIR_VK_FORMAT_R8G8B8A8_UNORM;
    ici.extent.width = w;
    ici.extent.height = h;
    ici.extent.depth = 1;
    ici.mipLevels = 1;
    ici.arrayLayers = 1;
    ici.samples = FIR_VK_SAMPLE_COUNT_1_BIT;
    ici.tiling = FIR_VK_IMAGE_TILING_OPTIMAL;
    ici.usage = FIR_VK_IMAGE_USAGE_TRANSFER_DST_BIT | FIR_VK_IMAGE_USAGE_SAMPLED_BIT;
    ici.sharingMode = FIR_VK_SHARING_MODE_EXCLUSIVE;
    ici.initialLayout = FIR_VK_IMAGE_LAYOUT_UNDEFINED;
    if (g_fir_vk3d.vkCreateImage(g_fir_vk3d.device, &ici, NULL, &slot->image) != FIR_VK_SUCCESS) {
        g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);
        g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
        return 0;
    }

    FirVkMemoryRequirements ireq;
    memset(&ireq, 0, sizeof(ireq));
    g_fir_vk3d.vkGetImageMemoryRequirements(g_fir_vk3d.device, slot->image, &ireq);
    int imi = fir_vk3d_find_mem_type(ireq.memoryTypeBits, FIR_VK_MEM_PROP_DEVICE_LOCAL_BIT);
    if (imi < 0) imi = fir_vk3d_find_mem_type(ireq.memoryTypeBits, 0U);
    if (imi < 0) {
        g_fir_vk3d.vkDestroyImage(g_fir_vk3d.device, slot->image, NULL);
        slot->image = 0;
        g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);
        g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
        return 0;
    }
    FirVkMemoryAllocateInfo imai;
    memset(&imai, 0, sizeof(imai));
    imai.sType = FIR_VK_STYPE_MEMORY_ALLOCATE_INFO;
    imai.allocationSize = ireq.size;
    imai.memoryTypeIndex = (uint32_t)imi;
    if (g_fir_vk3d.vkAllocateMemory(g_fir_vk3d.device, &imai, NULL, &slot->mem) != FIR_VK_SUCCESS ||
        g_fir_vk3d.vkBindImageMemory(g_fir_vk3d.device, slot->image, slot->mem, 0) != FIR_VK_SUCCESS) {
        if (slot->mem) g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, slot->mem, NULL);
        g_fir_vk3d.vkDestroyImage(g_fir_vk3d.device, slot->image, NULL);
        memset(slot, 0, sizeof(*slot));
        g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);
        g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
        return 0;
    }

    /* One-shot command buffer to transition & copy staging buffer -> VkImage */
    FirVkCommandBufferAllocateInfo cba;
    memset(&cba, 0, sizeof(cba));
    cba.sType = FIR_VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cba.commandPool = g_fir_vk3d.cmd_pool;
    cba.level = FIR_VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cba.commandBufferCount = 1;
    FirVkCommandBuffer cmd = NULL;
    if (g_fir_vk3d.vkAllocateCommandBuffers(g_fir_vk3d.device, &cba, &cmd) != FIR_VK_SUCCESS) {
        slot->used = 1;
        fir_vk3d_free_tex_slot(slot);
        g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);
        g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
        return 0;
    }

    FirVkCommandBufferBeginInfo cbi;
    memset(&cbi, 0, sizeof(cbi));
    cbi.sType = FIR_VK_STYPE_COMMAND_BUFFER_BEGIN_INFO;
    cbi.flags = FIR_VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    g_fir_vk3d.vkBeginCommandBuffer(cmd, &cbi);

    FirVkImageMemoryBarrier bar;
    memset(&bar, 0, sizeof(bar));
    bar.sType = FIR_VK_STYPE_IMAGE_MEMORY_BARRIER;
    bar.srcAccessMask = 0;
    bar.dstAccessMask = FIR_VK_ACCESS_TRANSFER_WRITE_BIT;
    bar.oldLayout = FIR_VK_IMAGE_LAYOUT_UNDEFINED;
    bar.newLayout = FIR_VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    bar.srcQueueFamilyIndex = FIR_VK_QUEUE_FAMILY_IGNORED;
    bar.dstQueueFamilyIndex = FIR_VK_QUEUE_FAMILY_IGNORED;
    bar.image = slot->image;
    bar.subresourceRange.aspectMask = FIR_VK_IMAGE_ASPECT_COLOR_BIT;
    bar.subresourceRange.levelCount = 1;
    bar.subresourceRange.layerCount = 1;
    g_fir_vk3d.vkCmdPipelineBarrier(
        cmd, FIR_VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, FIR_VK_PIPELINE_STAGE_TRANSFER_BIT,
        0, 0, NULL, 0, NULL, 1, &bar);

    FirVkBufferImageCopy reg;
    memset(&reg, 0, sizeof(reg));
    reg.imageSubresource.aspectMask = FIR_VK_IMAGE_ASPECT_COLOR_BIT;
    reg.imageSubresource.layerCount = 1;
    reg.imageExtent.width = w;
    reg.imageExtent.height = h;
    reg.imageExtent.depth = 1;
    g_fir_vk3d.vkCmdCopyBufferToImage(
        cmd, stg_buf, slot->image, FIR_VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &reg);

    bar.srcAccessMask = FIR_VK_ACCESS_TRANSFER_WRITE_BIT;
    bar.dstAccessMask = FIR_VK_ACCESS_SHADER_READ_BIT;
    bar.oldLayout = FIR_VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    bar.newLayout = FIR_VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
    g_fir_vk3d.vkCmdPipelineBarrier(
        cmd, FIR_VK_PIPELINE_STAGE_TRANSFER_BIT, FIR_VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT,
        0, 0, NULL, 0, NULL, 1, &bar);

    g_fir_vk3d.vkEndCommandBuffer(cmd);

    FirVkSubmitInfo sub;
    memset(&sub, 0, sizeof(sub));
    sub.sType = FIR_VK_STYPE_SUBMIT_INFO;
    sub.commandBufferCount = 1;
    sub.pCommandBuffers = &cmd;
    g_fir_vk3d.vkQueueSubmit(g_fir_vk3d.graphics_queue, 1, &sub, 0);
    g_fir_vk3d.vkQueueWaitIdle(g_fir_vk3d.graphics_queue);
    g_fir_vk3d.vkFreeCommandBuffers(g_fir_vk3d.device, g_fir_vk3d.cmd_pool, 1, &cmd);
    g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
    g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);

    FirVkImageViewCreateInfo ivci;
    memset(&ivci, 0, sizeof(ivci));
    ivci.sType = FIR_VK_STYPE_IMAGE_VIEW_CREATE_INFO;
    ivci.image = slot->image;
    ivci.viewType = FIR_VK_IMAGE_VIEW_TYPE_2D;
    ivci.format = FIR_VK_FORMAT_R8G8B8A8_UNORM;
    ivci.subresourceRange.aspectMask = FIR_VK_IMAGE_ASPECT_COLOR_BIT;
    ivci.subresourceRange.levelCount = 1;
    ivci.subresourceRange.layerCount = 1;
    if (g_fir_vk3d.vkCreateImageView(g_fir_vk3d.device, &ivci, NULL, &slot->view) != FIR_VK_SUCCESS) {
        slot->used = 1;
        fir_vk3d_free_tex_slot(slot);
        return 0;
    }

    FirVkSamplerCreateInfo sci;
    memset(&sci, 0, sizeof(sci));
    sci.sType = FIR_VK_STYPE_SAMPLER_CREATE_INFO;
    sci.magFilter = FIR_VK_FILTER_LINEAR;
    sci.minFilter = FIR_VK_FILTER_LINEAR;
    sci.mipmapMode = FIR_VK_SAMPLER_MIPMAP_MODE_LINEAR;
    sci.addressModeU = FIR_VK_SAMPLER_ADDRESS_MODE_REPEAT;
    sci.addressModeV = FIR_VK_SAMPLER_ADDRESS_MODE_REPEAT;
    sci.addressModeW = FIR_VK_SAMPLER_ADDRESS_MODE_REPEAT;
    sci.maxAnisotropy = 1.0f;
    sci.borderColor = FIR_VK_BORDER_COLOR_INT_OPAQUE_BLACK;
    if (g_fir_vk3d.vkCreateSampler(g_fir_vk3d.device, &sci, NULL, &slot->sampler) != FIR_VK_SUCCESS) {
        slot->used = 1;
        fir_vk3d_free_tex_slot(slot);
        return 0;
    }

    FirVkDescriptorSetAllocateInfo dsai;
    memset(&dsai, 0, sizeof(dsai));
    dsai.sType = FIR_VK_STYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    dsai.descriptorPool = g_fir_vk3d.desc_pool;
    dsai.descriptorSetCount = 1;
    dsai.pSetLayouts = &g_fir_vk3d.desc_layout;
    if (g_fir_vk3d.vkAllocateDescriptorSets(g_fir_vk3d.device, &dsai, &slot->desc_set) != FIR_VK_SUCCESS) {
        slot->used = 1;
        fir_vk3d_free_tex_slot(slot);
        return 0;
    }

    FirVkDescriptorImageInfo dii;
    dii.sampler = slot->sampler;
    dii.imageView = slot->view;
    dii.imageLayout = FIR_VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;

    FirVkWriteDescriptorSet wds;
    memset(&wds, 0, sizeof(wds));
    wds.sType = FIR_VK_STYPE_WRITE_DESCRIPTOR_SET;
    wds.dstSet = slot->desc_set;
    wds.dstBinding = 0;
    wds.descriptorCount = 1;
    wds.descriptorType = FIR_VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
    wds.pImageInfo = &dii;
    g_fir_vk3d.vkUpdateDescriptorSets(g_fir_vk3d.device, 1, &wds, 0, NULL);

    slot->width = w;
    slot->height = h;
    slot->used = 1;
    return 1;
}

uint64_t fir_vk3d_open(uint64_t w_arg, uint64_t h_arg) {
    if (g_fir_vk3d.initialized) fir_vk3d_cleanup();
    memset(&g_fir_vk3d, 0, sizeof(g_fir_vk3d));

    int w = (int)(int64_t)w_arg;
    int h = (int)(int64_t)h_arg;
    if (w <= 0) w = 960;
    if (h <= 0) h = 600;
    if (w > 4096) w = 4096;
    if (h > 4096) h = 4096;

#ifdef _WIN32
    void *slib = (void *)LoadLibraryA("SDL2.dll");
    void *vlib = (void *)LoadLibraryA("vulkan-1.dll");
#else
    void *slib = dlopen("libSDL2-2.0.so.0", RTLD_LAZY | RTLD_LOCAL);
    if (!slib) slib = dlopen("libSDL2.so", RTLD_LAZY | RTLD_LOCAL);
    void *vlib = dlopen("libvulkan.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!vlib) vlib = dlopen("libvulkan.so", RTLD_LAZY | RTLD_LOCAL);
#endif
    if (!slib || !vlib) {
        if (vlib) fir_vk_close_lib(vlib);
        if (slib) fir_vk_close_lib(slib);
        return 0ULL;
    }
    g_fir_vk3d.sdl_lib = slib;
    g_fir_vk3d.vk_lib  = vlib;

#ifdef _WIN32
#define FIR_VK3D_DLSYM(lib, sym) ((void *)GetProcAddress((HMODULE)(lib), (sym)))
#else
#define FIR_VK3D_DLSYM(lib, sym) dlsym((lib), (sym))
#endif

#define FIR_VK3D_LOAD_SDL(field, name) do { \
    void *_p = FIR_VK3D_DLSYM(slib, (name)); \
    if (!_p) { fir_vk3d_cleanup(); return 0ULL; } \
    memcpy(&g_fir_vk3d.field, &_p, sizeof(g_fir_vk3d.field)); \
} while (0)

    FIR_VK3D_LOAD_SDL(sdl_init, "SDL_Init");
    FIR_VK3D_LOAD_SDL(sdl_quit, "SDL_Quit");
    FIR_VK3D_LOAD_SDL(sdl_create_win, "SDL_CreateWindow");
    FIR_VK3D_LOAD_SDL(sdl_destroy_win, "SDL_DestroyWindow");
    FIR_VK3D_LOAD_SDL(sdl_poll_event, "SDL_PollEvent");
    FIR_VK3D_LOAD_SDL(sdl_get_kbd, "SDL_GetKeyboardState");
    FIR_VK3D_LOAD_SDL(sdl_vk_get_exts, "SDL_Vulkan_GetInstanceExtensions");
    FIR_VK3D_LOAD_SDL(sdl_vk_create_surf, "SDL_Vulkan_CreateSurface");
#undef FIR_VK3D_LOAD_SDL
    {
        void *_pm = FIR_VK3D_DLSYM(slib, "SDL_GetMouseState");
        if (_pm) memcpy(&g_fir_vk3d.sdl_get_mouse, &_pm, sizeof(g_fir_vk3d.sdl_get_mouse));
    }

    {
        void *raw_gipa = FIR_VK3D_DLSYM(vlib, "vkGetInstanceProcAddr");
        if (!raw_gipa) { fir_vk3d_cleanup(); return 0ULL; }
        memcpy(&g_fir_vk3d.vkGetInstanceProcAddr, &raw_gipa, sizeof(g_fir_vk3d.vkGetInstanceProcAddr));
    }
#undef FIR_VK3D_DLSYM

    if (g_fir_vk3d.sdl_init(FIR_VK3D_SDL_INIT_VIDEO) != 0) {
        fir_vk3d_cleanup();
        return 0ULL;
    }
    g_fir_vk3d.sdl_inited = 1;
    g_fir_vk3d.sdl_win = g_fir_vk3d.sdl_create_win(
        "JUDECCA Vulkan 1.x 3D",
        FIR_VK3D_SDL_WINPOS_CENTERED, FIR_VK3D_SDL_WINPOS_CENTERED,
        w, h, FIR_VK3D_SDL_WINDOW_VULKAN | FIR_VK3D_SDL_WINDOW_SHOWN | FIR_VK3D_SDL_WINDOW_RESIZABLE
    );
    if (!g_fir_vk3d.sdl_win) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    unsigned int ext_count = 0;
    if (!g_fir_vk3d.sdl_vk_get_exts(g_fir_vk3d.sdl_win, &ext_count, NULL) || ext_count == 0 || ext_count > 32U) {
        fir_vk3d_cleanup();
        return 0ULL;
    }
    const char *ext_names[32];
    if (!g_fir_vk3d.sdl_vk_get_exts(g_fir_vk3d.sdl_win, &ext_count, ext_names)) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    {
        FirPfnVkVoidFunction raw_ci = g_fir_vk3d.vkGetInstanceProcAddr(NULL, "vkCreateInstance");
        if (!raw_ci) { fir_vk3d_cleanup(); return 0ULL; }
        memcpy(&g_fir_vk3d.vkCreateInstance, &raw_ci, sizeof(g_fir_vk3d.vkCreateInstance));
    }

    FirVkApplicationInfo app_info;
    memset(&app_info, 0, sizeof(app_info));
    app_info.sType = FIR_VK_STYPE_APPLICATION_INFO;
    app_info.pApplicationName = "JudeccaVk3D";
    app_info.applicationVersion = FIR_VK_MAKE_VERSION(1, 0, 0);
    app_info.pEngineName = "JudeccaVk3D";
    app_info.engineVersion = FIR_VK_MAKE_VERSION(1, 0, 0);
    app_info.apiVersion = FIR_VK_MAKE_VERSION(1, 1, 0);

    FirVkInstanceCreateInfo inst_ci;
    memset(&inst_ci, 0, sizeof(inst_ci));
    inst_ci.sType = FIR_VK_STYPE_INSTANCE_CREATE_INFO;
    inst_ci.pApplicationInfo = &app_info;
    inst_ci.enabledExtensionCount = (uint32_t)ext_count;
    inst_ci.ppEnabledExtensionNames = ext_names;

    FirVkResult res = g_fir_vk3d.vkCreateInstance(&inst_ci, NULL, &g_fir_vk3d.instance);
    if (res == FIR_VK_ERROR_INCOMPATIBLE_DRIVER) {
        app_info.apiVersion = FIR_VK_MAKE_VERSION(1, 0, 0);
        res = g_fir_vk3d.vkCreateInstance(&inst_ci, NULL, &g_fir_vk3d.instance);
    }
    if (res != FIR_VK_SUCCESS || !g_fir_vk3d.instance) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

#define FIR_VK3D_LOAD_INST(field, name) do { \
    FirPfnVkVoidFunction _p = g_fir_vk3d.vkGetInstanceProcAddr(g_fir_vk3d.instance, (name)); \
    if (!_p) { fir_vk3d_cleanup(); return 0ULL; } \
    memcpy(&g_fir_vk3d.field, &_p, sizeof(g_fir_vk3d.field)); \
} while (0)

    FIR_VK3D_LOAD_INST(vkDestroyInstance, "vkDestroyInstance");
    FIR_VK3D_LOAD_INST(vkEnumeratePhysicalDevices, "vkEnumeratePhysicalDevices");
    FIR_VK3D_LOAD_INST(vkGetPhysicalDeviceProperties, "vkGetPhysicalDeviceProperties");
    FIR_VK3D_LOAD_INST(vkGetPhysicalDeviceQueueFamilyProperties, "vkGetPhysicalDeviceQueueFamilyProperties");
    FIR_VK3D_LOAD_INST(vkGetPhysicalDeviceMemoryProperties, "vkGetPhysicalDeviceMemoryProperties");
    FIR_VK3D_LOAD_INST(vkGetPhysicalDeviceFormatProperties, "vkGetPhysicalDeviceFormatProperties");
    FIR_VK3D_LOAD_INST(vkCreateDevice, "vkCreateDevice");
    FIR_VK3D_LOAD_INST(vkDestroyDevice, "vkDestroyDevice");
    FIR_VK3D_LOAD_INST(vkGetDeviceProcAddr, "vkGetDeviceProcAddr");
    FIR_VK3D_LOAD_INST(vkDestroySurfaceKHR, "vkDestroySurfaceKHR");
    FIR_VK3D_LOAD_INST(vkGetPhysicalDeviceSurfaceSupportKHR, "vkGetPhysicalDeviceSurfaceSupportKHR");
    FIR_VK3D_LOAD_INST(vkGetPhysicalDeviceSurfaceCapabilitiesKHR, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    FIR_VK3D_LOAD_INST(vkGetPhysicalDeviceSurfaceFormatsKHR, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    FIR_VK3D_LOAD_INST(vkGetPhysicalDeviceSurfacePresentModesKHR, "vkGetPhysicalDeviceSurfacePresentModesKHR");
#undef FIR_VK3D_LOAD_INST

    if (!g_fir_vk3d.sdl_vk_create_surf(g_fir_vk3d.sdl_win, g_fir_vk3d.instance, &g_fir_vk3d.surface) || !g_fir_vk3d.surface) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    /* Pick best physical device with graphics + present support */
    uint32_t dev_count = 0;
    res = g_fir_vk3d.vkEnumeratePhysicalDevices(g_fir_vk3d.instance, &dev_count, NULL);
    if (res != FIR_VK_SUCCESS || dev_count == 0) {
        fir_vk3d_cleanup();
        return 0ULL;
    }
    uint32_t fetch_count = dev_count > 32U ? 32U : dev_count;
    FirVkPhysicalDevice devs[32];
    res = g_fir_vk3d.vkEnumeratePhysicalDevices(g_fir_vk3d.instance, &fetch_count, devs);
    if (res != FIR_VK_SUCCESS || fetch_count == 0) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    int best_score = -1;
    int found_dev = 0;
    for (uint32_t i = 0; i < fetch_count; i++) {
        uint32_t qf_count = 0;
        g_fir_vk3d.vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qf_count, NULL);
        if (qf_count == 0) continue;
        uint32_t qf_fetch = qf_count > 32U ? 32U : qf_count;
        FirVkQueueFamilyProperties qfs[32];
        g_fir_vk3d.vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qf_fetch, qfs);

        int gfx_qf = -1, pres_qf = -1;
        for (uint32_t q = 0; q < qf_fetch; q++) {
            if (qfs[q].queueCount == 0) continue;
            int has_gfx = (qfs[q].queueFlags & FIR_VK_QUEUE_GRAPHICS_BIT) != 0;
            FirVkBool32 has_pres = 0;
            g_fir_vk3d.vkGetPhysicalDeviceSurfaceSupportKHR(devs[i], q, g_fir_vk3d.surface, &has_pres);
            if (has_gfx && has_pres) {
                gfx_qf = (int)q;
                pres_qf = (int)q;
                break;
            }
            if (has_gfx && gfx_qf < 0) gfx_qf = (int)q;
            if (has_pres && pres_qf < 0) pres_qf = (int)q;
        }
        if (gfx_qf < 0 || pres_qf < 0) continue;

        FirVkPhysicalDeviceProperties p;
        memset(&p, 0, sizeof(p));
        g_fir_vk3d.vkGetPhysicalDeviceProperties(devs[i], &p);
        int sc = fir_vk_score_device_type(p.deviceType);
        if (sc > best_score) {
            best_score = sc;
            found_dev = 1;
            g_fir_vk3d.phys_dev = devs[i];
            g_fir_vk3d.props = p;
            g_fir_vk3d.props.deviceName[255] = '\0';
            g_fir_vk3d.graphics_qf = (uint32_t)gfx_qf;
            g_fir_vk3d.present_qf  = (uint32_t)pres_qf;
        }
    }
    if (!found_dev) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    g_fir_vk3d.vkGetPhysicalDeviceMemoryProperties(g_fir_vk3d.phys_dev, &g_fir_vk3d.mem_props);

    /* Create logical device with VK_KHR_swapchain */
    float q_prio = 1.0f;
    FirVkDeviceQueueCreateInfo q_cis[2];
    memset(q_cis, 0, sizeof(q_cis));
    uint32_t q_ci_count = 1;
    q_cis[0].sType = FIR_VK_STYPE_DEVICE_QUEUE_CREATE_INFO;
    q_cis[0].queueFamilyIndex = g_fir_vk3d.graphics_qf;
    q_cis[0].queueCount = 1;
    q_cis[0].pQueuePriorities = &q_prio;
    if (g_fir_vk3d.present_qf != g_fir_vk3d.graphics_qf) {
        q_ci_count = 2;
        q_cis[1].sType = FIR_VK_STYPE_DEVICE_QUEUE_CREATE_INFO;
        q_cis[1].queueFamilyIndex = g_fir_vk3d.present_qf;
        q_cis[1].queueCount = 1;
        q_cis[1].pQueuePriorities = &q_prio;
    }

    const char *dev_exts[1] = { "VK_KHR_swapchain" };
    FirVkDeviceCreateInfo dev_ci;
    memset(&dev_ci, 0, sizeof(dev_ci));
    dev_ci.sType = FIR_VK_STYPE_DEVICE_CREATE_INFO;
    dev_ci.queueCreateInfoCount = q_ci_count;
    dev_ci.pQueueCreateInfos = q_cis;
    dev_ci.enabledExtensionCount = 1;
    dev_ci.ppEnabledExtensionNames = dev_exts;

    res = g_fir_vk3d.vkCreateDevice(g_fir_vk3d.phys_dev, &dev_ci, NULL, &g_fir_vk3d.device);
    if (res != FIR_VK_SUCCESS || !g_fir_vk3d.device) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

#define FIR_VK3D_LOAD_DEV(field, name) do { \
    FirPfnVkVoidFunction _p = g_fir_vk3d.vkGetDeviceProcAddr(g_fir_vk3d.device, (name)); \
    if (!_p) { fir_vk3d_cleanup(); return 0ULL; } \
    memcpy(&g_fir_vk3d.field, &_p, sizeof(g_fir_vk3d.field)); \
} while (0)

    FIR_VK3D_LOAD_DEV(vkGetDeviceQueue, "vkGetDeviceQueue");
    FIR_VK3D_LOAD_DEV(vkDeviceWaitIdle, "vkDeviceWaitIdle");
    FIR_VK3D_LOAD_DEV(vkCreateSwapchainKHR, "vkCreateSwapchainKHR");
    FIR_VK3D_LOAD_DEV(vkDestroySwapchainKHR, "vkDestroySwapchainKHR");
    FIR_VK3D_LOAD_DEV(vkGetSwapchainImagesKHR, "vkGetSwapchainImagesKHR");
    FIR_VK3D_LOAD_DEV(vkAcquireNextImageKHR, "vkAcquireNextImageKHR");
    FIR_VK3D_LOAD_DEV(vkQueuePresentKHR, "vkQueuePresentKHR");
    FIR_VK3D_LOAD_DEV(vkCreateImage, "vkCreateImage");
    FIR_VK3D_LOAD_DEV(vkDestroyImage, "vkDestroyImage");
    FIR_VK3D_LOAD_DEV(vkGetImageMemoryRequirements, "vkGetImageMemoryRequirements");
    FIR_VK3D_LOAD_DEV(vkBindImageMemory, "vkBindImageMemory");
    FIR_VK3D_LOAD_DEV(vkCreateImageView, "vkCreateImageView");
    FIR_VK3D_LOAD_DEV(vkDestroyImageView, "vkDestroyImageView");
    FIR_VK3D_LOAD_DEV(vkCreateRenderPass, "vkCreateRenderPass");
    FIR_VK3D_LOAD_DEV(vkDestroyRenderPass, "vkDestroyRenderPass");
    FIR_VK3D_LOAD_DEV(vkCreateFramebuffer, "vkCreateFramebuffer");
    FIR_VK3D_LOAD_DEV(vkDestroyFramebuffer, "vkDestroyFramebuffer");
    FIR_VK3D_LOAD_DEV(vkCreateShaderModule, "vkCreateShaderModule");
    FIR_VK3D_LOAD_DEV(vkDestroyShaderModule, "vkDestroyShaderModule");
    FIR_VK3D_LOAD_DEV(vkCreatePipelineLayout, "vkCreatePipelineLayout");
    FIR_VK3D_LOAD_DEV(vkDestroyPipelineLayout, "vkDestroyPipelineLayout");
    FIR_VK3D_LOAD_DEV(vkCreateGraphicsPipelines, "vkCreateGraphicsPipelines");
    FIR_VK3D_LOAD_DEV(vkDestroyPipeline, "vkDestroyPipeline");
    FIR_VK3D_LOAD_DEV(vkCreateCommandPool, "vkCreateCommandPool");
    FIR_VK3D_LOAD_DEV(vkDestroyCommandPool, "vkDestroyCommandPool");
    FIR_VK3D_LOAD_DEV(vkAllocateCommandBuffers, "vkAllocateCommandBuffers");
    FIR_VK3D_LOAD_DEV(vkResetCommandBuffer, "vkResetCommandBuffer");
    FIR_VK3D_LOAD_DEV(vkBeginCommandBuffer, "vkBeginCommandBuffer");
    FIR_VK3D_LOAD_DEV(vkEndCommandBuffer, "vkEndCommandBuffer");
    FIR_VK3D_LOAD_DEV(vkCreateSemaphore, "vkCreateSemaphore");
    FIR_VK3D_LOAD_DEV(vkDestroySemaphore, "vkDestroySemaphore");
    FIR_VK3D_LOAD_DEV(vkCreateFence, "vkCreateFence");
    FIR_VK3D_LOAD_DEV(vkDestroyFence, "vkDestroyFence");
    FIR_VK3D_LOAD_DEV(vkWaitForFences, "vkWaitForFences");
    FIR_VK3D_LOAD_DEV(vkResetFences, "vkResetFences");
    FIR_VK3D_LOAD_DEV(vkQueueSubmit, "vkQueueSubmit");
    FIR_VK3D_LOAD_DEV(vkCreateBuffer, "vkCreateBuffer");
    FIR_VK3D_LOAD_DEV(vkDestroyBuffer, "vkDestroyBuffer");
    FIR_VK3D_LOAD_DEV(vkGetBufferMemoryRequirements, "vkGetBufferMemoryRequirements");
    FIR_VK3D_LOAD_DEV(vkAllocateMemory, "vkAllocateMemory");
    FIR_VK3D_LOAD_DEV(vkFreeMemory, "vkFreeMemory");
    FIR_VK3D_LOAD_DEV(vkBindBufferMemory, "vkBindBufferMemory");
    FIR_VK3D_LOAD_DEV(vkMapMemory, "vkMapMemory");
    FIR_VK3D_LOAD_DEV(vkUnmapMemory, "vkUnmapMemory");
    FIR_VK3D_LOAD_DEV(vkCmdBeginRenderPass, "vkCmdBeginRenderPass");
    FIR_VK3D_LOAD_DEV(vkCmdEndRenderPass, "vkCmdEndRenderPass");
    FIR_VK3D_LOAD_DEV(vkCmdBindPipeline, "vkCmdBindPipeline");
    FIR_VK3D_LOAD_DEV(vkCmdSetViewport, "vkCmdSetViewport");
    FIR_VK3D_LOAD_DEV(vkCmdSetScissor, "vkCmdSetScissor");
    FIR_VK3D_LOAD_DEV(vkCmdPushConstants, "vkCmdPushConstants");
    FIR_VK3D_LOAD_DEV(vkCmdBindVertexBuffers, "vkCmdBindVertexBuffers");
    FIR_VK3D_LOAD_DEV(vkCmdDraw, "vkCmdDraw");
    FIR_VK3D_LOAD_DEV(vkCmdPipelineBarrier, "vkCmdPipelineBarrier");
    FIR_VK3D_LOAD_DEV(vkCmdCopyImageToBuffer, "vkCmdCopyImageToBuffer");
    FIR_VK3D_LOAD_DEV(vkCmdCopyBufferToImage, "vkCmdCopyBufferToImage");
    FIR_VK3D_LOAD_DEV(vkQueueWaitIdle, "vkQueueWaitIdle");
    FIR_VK3D_LOAD_DEV(vkFreeCommandBuffers, "vkFreeCommandBuffers");
    FIR_VK3D_LOAD_DEV(vkCreateSampler, "vkCreateSampler");
    FIR_VK3D_LOAD_DEV(vkDestroySampler, "vkDestroySampler");
    FIR_VK3D_LOAD_DEV(vkCreateDescriptorSetLayout, "vkCreateDescriptorSetLayout");
    FIR_VK3D_LOAD_DEV(vkDestroyDescriptorSetLayout, "vkDestroyDescriptorSetLayout");
    FIR_VK3D_LOAD_DEV(vkCreateDescriptorPool, "vkCreateDescriptorPool");
    FIR_VK3D_LOAD_DEV(vkDestroyDescriptorPool, "vkDestroyDescriptorPool");
    FIR_VK3D_LOAD_DEV(vkAllocateDescriptorSets, "vkAllocateDescriptorSets");
    FIR_VK3D_LOAD_DEV(vkFreeDescriptorSets, "vkFreeDescriptorSets");
    FIR_VK3D_LOAD_DEV(vkUpdateDescriptorSets, "vkUpdateDescriptorSets");
    FIR_VK3D_LOAD_DEV(vkCmdBindDescriptorSets, "vkCmdBindDescriptorSets");
    FIR_VK3D_LOAD_DEV(vkCmdSetBlendConstants, "vkCmdSetBlendConstants");
#undef FIR_VK3D_LOAD_DEV

    g_fir_vk3d.vkGetDeviceQueue(g_fir_vk3d.device, g_fir_vk3d.graphics_qf, 0, &g_fir_vk3d.graphics_queue);
    g_fir_vk3d.vkGetDeviceQueue(g_fir_vk3d.device, g_fir_vk3d.present_qf, 0, &g_fir_vk3d.present_queue);

    /* Query surface formats */
    uint32_t fmt_count = 0;
    g_fir_vk3d.vkGetPhysicalDeviceSurfaceFormatsKHR(g_fir_vk3d.phys_dev, g_fir_vk3d.surface, &fmt_count, NULL);
    if (fmt_count == 0) {
        fir_vk3d_cleanup();
        return 0ULL;
    }
    uint32_t fmt_fetch = fmt_count > 64U ? 64U : fmt_count;
    FirVkSurfaceFormatKHR fmts[64];
    g_fir_vk3d.vkGetPhysicalDeviceSurfaceFormatsKHR(g_fir_vk3d.phys_dev, g_fir_vk3d.surface, &fmt_fetch, fmts);

    FirVkSurfaceFormatKHR chosen_fmt = fmts[0];
    int fmt_rank = 0;
    for (uint32_t i = 0; i < fmt_fetch; i++) {
        int r = 0;
        if (fmts[i].format == FIR_VK_FORMAT_B8G8R8A8_UNORM)      r = 4;
        else if (fmts[i].format == FIR_VK_FORMAT_R8G8B8A8_UNORM) r = 3;
        else if (fmts[i].format == FIR_VK_FORMAT_B8G8R8A8_SRGB)  r = 2;
        else if (fmts[i].format == FIR_VK_FORMAT_R8G8B8A8_SRGB)  r = 1;
        if (r > fmt_rank) {
            fmt_rank = r;
            chosen_fmt = fmts[i];
        }
    }
    g_fir_vk3d.swap_format = chosen_fmt.format;
    g_fir_vk3d.swap_color_space = chosen_fmt.colorSpace;
    g_fir_vk3d.swap_is_bgra = (chosen_fmt.format == FIR_VK_FORMAT_B8G8R8A8_UNORM ||
                               chosen_fmt.format == FIR_VK_FORMAT_B8G8R8A8_SRGB);

    /* Depth format (D32_SFLOAT with D16_UNORM fallback) */
    FirVkFormatProperties dfp;
    memset(&dfp, 0, sizeof(dfp));
    g_fir_vk3d.vkGetPhysicalDeviceFormatProperties(g_fir_vk3d.phys_dev, FIR_VK_FORMAT_D32_SFLOAT, &dfp);
    if (dfp.optimalTilingFeatures & FIR_VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) {
        g_fir_vk3d.depth_format = FIR_VK_FORMAT_D32_SFLOAT;
    } else {
        g_fir_vk3d.depth_format = FIR_VK_FORMAT_D16_UNORM;
    }

    /* Render pass (color CLEAR + depth CLEAR) */
    FirVkAttachmentDescription atts[2];
    memset(atts, 0, sizeof(atts));
    atts[0].format = g_fir_vk3d.swap_format;
    atts[0].samples = FIR_VK_SAMPLE_COUNT_1_BIT;
    atts[0].loadOp = FIR_VK_ATTACHMENT_LOAD_OP_CLEAR;
    atts[0].storeOp = FIR_VK_ATTACHMENT_STORE_OP_STORE;
    atts[0].stencilLoadOp = FIR_VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    atts[0].stencilStoreOp = FIR_VK_ATTACHMENT_STORE_OP_DONT_CARE;
    atts[0].initialLayout = FIR_VK_IMAGE_LAYOUT_UNDEFINED;
    atts[0].finalLayout = FIR_VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;

    atts[1].format = g_fir_vk3d.depth_format;
    atts[1].samples = FIR_VK_SAMPLE_COUNT_1_BIT;
    atts[1].loadOp = FIR_VK_ATTACHMENT_LOAD_OP_CLEAR;
    atts[1].storeOp = FIR_VK_ATTACHMENT_STORE_OP_DONT_CARE;
    atts[1].stencilLoadOp = FIR_VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    atts[1].stencilStoreOp = FIR_VK_ATTACHMENT_STORE_OP_DONT_CARE;
    atts[1].initialLayout = FIR_VK_IMAGE_LAYOUT_UNDEFINED;
    atts[1].finalLayout = FIR_VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL;

    FirVkAttachmentReference color_ref = { 0U, FIR_VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL };
    FirVkAttachmentReference depth_ref = { 1U, FIR_VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL };

    FirVkSubpassDescription subpass;
    memset(&subpass, 0, sizeof(subpass));
    subpass.pipelineBindPoint = FIR_VK_PIPELINE_BIND_POINT_GRAPHICS;
    subpass.colorAttachmentCount = 1;
    subpass.pColorAttachments = &color_ref;
    subpass.pDepthStencilAttachment = &depth_ref;

    FirVkSubpassDependency dep;
    memset(&dep, 0, sizeof(dep));
    dep.srcSubpass = FIR_VK_SUBPASS_EXTERNAL;
    dep.dstSubpass = 0;
    dep.srcStageMask = FIR_VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT | FIR_VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT;
    dep.dstStageMask = FIR_VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT | FIR_VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT;
    dep.dstAccessMask = FIR_VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT | FIR_VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT;

    FirVkRenderPassCreateInfo rp_ci;
    memset(&rp_ci, 0, sizeof(rp_ci));
    rp_ci.sType = FIR_VK_STYPE_RENDER_PASS_CREATE_INFO;
    rp_ci.attachmentCount = 2;
    rp_ci.pAttachments = atts;
    rp_ci.subpassCount = 1;
    rp_ci.pSubpasses = &subpass;
    rp_ci.dependencyCount = 1;
    rp_ci.pDependencies = &dep;
    if (g_fir_vk3d.vkCreateRenderPass(g_fir_vk3d.device, &rp_ci, NULL, &g_fir_vk3d.render_pass) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    if (!fir_vk3d_create_swapchain_objs((uint32_t)w, (uint32_t)h)) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    /* Descriptor Set Layout (set=0, binding=0: combined image sampler) & Descriptor Pool */
    FirVkDescriptorSetLayoutBinding dslb;
    memset(&dslb, 0, sizeof(dslb));
    dslb.binding = 0;
    dslb.descriptorType = FIR_VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
    dslb.descriptorCount = 1;
    dslb.stageFlags = FIR_VK_SHADER_STAGE_FRAGMENT_BIT;

    FirVkDescriptorSetLayoutCreateInfo dsl_ci;
    memset(&dsl_ci, 0, sizeof(dsl_ci));
    dsl_ci.sType = FIR_VK_STYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    dsl_ci.bindingCount = 1;
    dsl_ci.pBindings = &dslb;
    if (g_fir_vk3d.vkCreateDescriptorSetLayout(g_fir_vk3d.device, &dsl_ci, NULL, &g_fir_vk3d.desc_layout) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    FirVkDescriptorPoolSize dps;
    dps.type = FIR_VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
    dps.descriptorCount = 64;
    FirVkDescriptorPoolCreateInfo dp_ci;
    memset(&dp_ci, 0, sizeof(dp_ci));
    dp_ci.sType = FIR_VK_STYPE_DESCRIPTOR_POOL_CREATE_INFO;
    dp_ci.flags = FIR_VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT;
    dp_ci.maxSets = 64;
    dp_ci.poolSizeCount = 1;
    dp_ci.pPoolSizes = &dps;
    if (g_fir_vk3d.vkCreateDescriptorPool(g_fir_vk3d.device, &dp_ci, NULL, &g_fir_vk3d.desc_pool) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    /* SPIR-V 1.0 Shader Modules (custom override if loaded via fir_vk3d_load_spirv) */
    FirVkShaderModuleCreateInfo vsm_ci;
    memset(&vsm_ci, 0, sizeof(vsm_ci));
    vsm_ci.sType = FIR_VK_STYPE_SHADER_MODULE_CREATE_INFO;
    if (g_fir_vk3d_custom_vert_spv && g_fir_vk3d_custom_vert_size >= 20U) {
        vsm_ci.codeSize = g_fir_vk3d_custom_vert_size;
        vsm_ci.pCode = g_fir_vk3d_custom_vert_spv;
    } else {
        vsm_ci.codeSize = sizeof(FIR_VK3D_VERT_SPV);
        vsm_ci.pCode = FIR_VK3D_VERT_SPV;
    }
    if (g_fir_vk3d.vkCreateShaderModule(g_fir_vk3d.device, &vsm_ci, NULL, &g_fir_vk3d.vert_mod) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    FirVkShaderModuleCreateInfo fsm_ci;
    memset(&fsm_ci, 0, sizeof(fsm_ci));
    fsm_ci.sType = FIR_VK_STYPE_SHADER_MODULE_CREATE_INFO;
    if (g_fir_vk3d_custom_frag_spv && g_fir_vk3d_custom_frag_size >= 20U) {
        fsm_ci.codeSize = g_fir_vk3d_custom_frag_size;
        fsm_ci.pCode = g_fir_vk3d_custom_frag_spv;
    } else {
        fsm_ci.codeSize = sizeof(FIR_VK3D_FRAG_SPV);
        fsm_ci.pCode = FIR_VK3D_FRAG_SPV;
    }
    if (g_fir_vk3d.vkCreateShaderModule(g_fir_vk3d.device, &fsm_ci, NULL, &g_fir_vk3d.frag_mod) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    /* Pipeline Layout (set=0 sampler2D + 64-byte vertex push constant for mat4 uMVP) */
    FirVkPushConstantRange pcr;
    pcr.stageFlags = FIR_VK_SHADER_STAGE_VERTEX_BIT;
    pcr.offset = 0;
    pcr.size = 64;

    FirVkPipelineLayoutCreateInfo pl_ci;
    memset(&pl_ci, 0, sizeof(pl_ci));
    pl_ci.sType = FIR_VK_STYPE_PIPELINE_LAYOUT_CREATE_INFO;
    pl_ci.setLayoutCount = 1;
    pl_ci.pSetLayouts = &g_fir_vk3d.desc_layout;
    pl_ci.pushConstantRangeCount = 1;
    pl_ci.pPushConstantRanges = &pcr;
    if (g_fir_vk3d.vkCreatePipelineLayout(g_fir_vk3d.device, &pl_ci, NULL, &g_fir_vk3d.pipe_layout) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    /* Graphics Pipelines (opaque + alpha-blended) */
    FirVkPipelineShaderStageCreateInfo stages[2];
    memset(stages, 0, sizeof(stages));
    stages[0].sType = FIR_VK_STYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[0].stage = FIR_VK_SHADER_STAGE_VERTEX_BIT;
    stages[0].module = g_fir_vk3d.vert_mod;
    stages[0].pName = "main";
    stages[1].sType = FIR_VK_STYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[1].stage = FIR_VK_SHADER_STAGE_FRAGMENT_BIT;
    stages[1].module = g_fir_vk3d.frag_mod;
    stages[1].pName = "main";

    FirVkVertexInputBindingDescription vbind = { 0U, FIR_VK3D_VERT_STRIDE, FIR_VK_VERTEX_INPUT_RATE_VERTEX };
    FirVkVertexInputAttributeDescription vattrs[4] = {
        { 0U, 0U, FIR_VK_FORMAT_R32G32B32_SFLOAT, 0U },
        { 1U, 0U, FIR_VK_FORMAT_R32G32B32_SFLOAT, 12U },
        { 2U, 0U, FIR_VK_FORMAT_R32G32_SFLOAT,    24U },
        { 3U, 0U, FIR_VK_FORMAT_R32G32B32_SFLOAT, 32U }
    };
    FirVkPipelineVertexInputStateCreateInfo vi_ci;
    memset(&vi_ci, 0, sizeof(vi_ci));
    vi_ci.sType = FIR_VK_STYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;
    vi_ci.vertexBindingDescriptionCount = 1;
    vi_ci.pVertexBindingDescriptions = &vbind;
    vi_ci.vertexAttributeDescriptionCount = 4;
    vi_ci.pVertexAttributeDescriptions = vattrs;

    FirVkPipelineInputAssemblyStateCreateInfo ia_ci;
    memset(&ia_ci, 0, sizeof(ia_ci));
    ia_ci.sType = FIR_VK_STYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
    ia_ci.topology = FIR_VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;

    FirVkPipelineViewportStateCreateInfo vp_ci;
    memset(&vp_ci, 0, sizeof(vp_ci));
    vp_ci.sType = FIR_VK_STYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
    vp_ci.viewportCount = 1;
    vp_ci.scissorCount = 1;

    FirVkPipelineRasterizationStateCreateInfo rs_ci;
    memset(&rs_ci, 0, sizeof(rs_ci));
    rs_ci.sType = FIR_VK_STYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
    rs_ci.polygonMode = FIR_VK_POLYGON_MODE_FILL;
    rs_ci.cullMode = FIR_VK_CULL_MODE_NONE;
    rs_ci.frontFace = FIR_VK_FRONT_FACE_COUNTER_CLOCKWISE;
    rs_ci.lineWidth = 1.0f;

    FirVkPipelineMultisampleStateCreateInfo ms_ci;
    memset(&ms_ci, 0, sizeof(ms_ci));
    ms_ci.sType = FIR_VK_STYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
    ms_ci.rasterizationSamples = FIR_VK_SAMPLE_COUNT_1_BIT;

    FirVkPipelineDepthStencilStateCreateInfo ds_ci;
    memset(&ds_ci, 0, sizeof(ds_ci));
    ds_ci.sType = FIR_VK_STYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO;
    ds_ci.depthTestEnable = 1U;
    ds_ci.depthWriteEnable = 1U;
    ds_ci.depthCompareOp = FIR_VK_COMPARE_OP_LESS;

    FirVkPipelineColorBlendAttachmentState cb_att;
    memset(&cb_att, 0, sizeof(cb_att));
    cb_att.colorWriteMask = 0xFU;

    FirVkPipelineColorBlendStateCreateInfo cb_ci;
    memset(&cb_ci, 0, sizeof(cb_ci));
    cb_ci.sType = FIR_VK_STYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
    cb_ci.attachmentCount = 1;
    cb_ci.pAttachments = &cb_att;

    uint32_t dyn_states[2] = { FIR_VK_DYNAMIC_STATE_VIEWPORT, FIR_VK_DYNAMIC_STATE_SCISSOR };
    FirVkPipelineDynamicStateCreateInfo dyn_ci;
    memset(&dyn_ci, 0, sizeof(dyn_ci));
    dyn_ci.sType = FIR_VK_STYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO;
    dyn_ci.dynamicStateCount = 2;
    dyn_ci.pDynamicStates = dyn_states;

    FirVkGraphicsPipelineCreateInfo gp_ci;
    memset(&gp_ci, 0, sizeof(gp_ci));
    gp_ci.sType = FIR_VK_STYPE_GRAPHICS_PIPELINE_CREATE_INFO;
    gp_ci.stageCount = 2;
    gp_ci.pStages = stages;
    gp_ci.pVertexInputState = &vi_ci;
    gp_ci.pInputAssemblyState = &ia_ci;
    gp_ci.pViewportState = &vp_ci;
    gp_ci.pRasterizationState = &rs_ci;
    gp_ci.pMultisampleState = &ms_ci;
    gp_ci.pDepthStencilState = &ds_ci;
    gp_ci.pColorBlendState = &cb_ci;
    gp_ci.pDynamicState = &dyn_ci;
    gp_ci.layout = g_fir_vk3d.pipe_layout;
    gp_ci.renderPass = g_fir_vk3d.render_pass;
    gp_ci.subpass = 0;
    gp_ci.basePipelineIndex = -1;

    if (g_fir_vk3d.vkCreateGraphicsPipelines(g_fir_vk3d.device, 0, 1, &gp_ci, NULL, &g_fir_vk3d.pipeline) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    /* Alpha-blended pipeline (SRC_ALPHA / ONE_MINUS_SRC_ALPHA, depthWriteEnable = VK_FALSE) */
    ds_ci.depthWriteEnable = 0U;
    cb_att.blendEnable = 1U;
    cb_att.srcColorBlendFactor = FIR_VK_BLEND_FACTOR_SRC_ALPHA;
    cb_att.dstColorBlendFactor = FIR_VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
    cb_att.colorBlendOp = FIR_VK_BLEND_OP_ADD;
    cb_att.srcAlphaBlendFactor = FIR_VK_BLEND_FACTOR_ONE;
    cb_att.dstAlphaBlendFactor = FIR_VK_BLEND_FACTOR_ZERO;
    cb_att.alphaBlendOp = FIR_VK_BLEND_OP_ADD;
    if (g_fir_vk3d.vkCreateGraphicsPipelines(g_fir_vk3d.device, 0, 1, &gp_ci, NULL, &g_fir_vk3d.pipeline_blend) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    /* Constant-alpha blended pipeline for fir_vk3d_material(..., alpha_milli < 1000) */
    {
        uint32_t dyn_states_bc[3] = {
            FIR_VK_DYNAMIC_STATE_VIEWPORT,
            FIR_VK_DYNAMIC_STATE_SCISSOR,
            FIR_VK_DYNAMIC_STATE_BLEND_CONSTANTS
        };
        dyn_ci.dynamicStateCount = 3;
        dyn_ci.pDynamicStates = dyn_states_bc;
        cb_att.srcColorBlendFactor = FIR_VK_BLEND_FACTOR_CONSTANT_ALPHA;
        cb_att.dstColorBlendFactor = FIR_VK_BLEND_FACTOR_ONE_MINUS_CONSTANT_ALPHA;
        if (g_fir_vk3d.vkCreateGraphicsPipelines(g_fir_vk3d.device, 0, 1, &gp_ci, NULL, &g_fir_vk3d.pipeline_blend_const) != FIR_VK_SUCCESS) {
            fir_vk3d_cleanup();
            return 0ULL;
        }
    }

    /* Command pool, command buffer, semaphores, fence */
    FirVkCommandPoolCreateInfo cp_ci;
    memset(&cp_ci, 0, sizeof(cp_ci));
    cp_ci.sType = FIR_VK_STYPE_COMMAND_POOL_CREATE_INFO;
    cp_ci.flags = FIR_VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    cp_ci.queueFamilyIndex = g_fir_vk3d.graphics_qf;
    if (g_fir_vk3d.vkCreateCommandPool(g_fir_vk3d.device, &cp_ci, NULL, &g_fir_vk3d.cmd_pool) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    FirVkCommandBufferAllocateInfo cba_ci;
    memset(&cba_ci, 0, sizeof(cba_ci));
    cba_ci.sType = FIR_VK_STYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cba_ci.commandPool = g_fir_vk3d.cmd_pool;
    cba_ci.level = FIR_VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cba_ci.commandBufferCount = 1;
    if (g_fir_vk3d.vkAllocateCommandBuffers(g_fir_vk3d.device, &cba_ci, &g_fir_vk3d.cmd_buf) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    FirVkSemaphoreCreateInfo sem_ci;
    memset(&sem_ci, 0, sizeof(sem_ci));
    sem_ci.sType = FIR_VK_STYPE_SEMAPHORE_CREATE_INFO;
    if (g_fir_vk3d.vkCreateSemaphore(g_fir_vk3d.device, &sem_ci, NULL, &g_fir_vk3d.img_avail_sem) != FIR_VK_SUCCESS ||
        g_fir_vk3d.vkCreateSemaphore(g_fir_vk3d.device, &sem_ci, NULL, &g_fir_vk3d.render_done_sem) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    FirVkFenceCreateInfo fnc_ci;
    memset(&fnc_ci, 0, sizeof(fnc_ci));
    fnc_ci.sType = FIR_VK_STYPE_FENCE_CREATE_INFO;
    fnc_ci.flags = FIR_VK_FENCE_CREATE_SIGNALED_BIT;
    if (g_fir_vk3d.vkCreateFence(g_fir_vk3d.device, &fnc_ci, NULL, &g_fir_vk3d.in_flight_fence) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    /* Default 1x1 opaque white texture at handle 0 */
    {
        static const uint8_t white_px[4] = { 255, 255, 255, 255 };
        if (!fir_vk3d_upload_rgba_texture(1U, 1U, white_px, &g_fir_vk3d.textures[0])) {
            fir_vk3d_cleanup();
            return 0ULL;
        }
    }

    /* Host-visible coherent dynamic vertex buffer (262,144 verts * 44 bytes = ~11.5 MB) */
    FirVkDeviceSize vb_size = (FirVkDeviceSize)FIR_VK3D_MAX_VERTS * (FirVkDeviceSize)FIR_VK3D_VERT_STRIDE;
    FirVkBufferCreateInfo vb_ci;
    memset(&vb_ci, 0, sizeof(vb_ci));
    vb_ci.sType = FIR_VK_STYPE_BUFFER_CREATE_INFO;
    vb_ci.size = vb_size;
    vb_ci.usage = FIR_VK_BUFFER_USAGE_VERTEX_BUFFER_BIT;
    vb_ci.sharingMode = FIR_VK_SHARING_MODE_EXCLUSIVE;
    if (g_fir_vk3d.vkCreateBuffer(g_fir_vk3d.device, &vb_ci, NULL, &g_fir_vk3d.vb_buf) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    FirVkMemoryRequirements vreq;
    memset(&vreq, 0, sizeof(vreq));
    g_fir_vk3d.vkGetBufferMemoryRequirements(g_fir_vk3d.device, g_fir_vk3d.vb_buf, &vreq);
    int vmem_idx = fir_vk3d_find_mem_type(
        vreq.memoryTypeBits,
        FIR_VK_MEM_PROP_HOST_VISIBLE_BIT | FIR_VK_MEM_PROP_HOST_COHERENT_BIT);
    if (vmem_idx < 0) {
        fir_vk3d_cleanup();
        return 0ULL;
    }
    FirVkMemoryAllocateInfo vmai;
    memset(&vmai, 0, sizeof(vmai));
    vmai.sType = FIR_VK_STYPE_MEMORY_ALLOCATE_INFO;
    vmai.allocationSize = vreq.size;
    vmai.memoryTypeIndex = (uint32_t)vmem_idx;
    if (g_fir_vk3d.vkAllocateMemory(g_fir_vk3d.device, &vmai, NULL, &g_fir_vk3d.vb_mem) != FIR_VK_SUCCESS ||
        g_fir_vk3d.vkBindBufferMemory(g_fir_vk3d.device, g_fir_vk3d.vb_buf, g_fir_vk3d.vb_mem, 0) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }
    void *mapped = NULL;
    if (g_fir_vk3d.vkMapMemory(g_fir_vk3d.device, g_fir_vk3d.vb_mem, 0, vb_size, 0, &mapped) != FIR_VK_SUCCESS || !mapped) {
        fir_vk3d_cleanup();
        return 0ULL;
    }
    g_fir_vk3d.vb_ptr = (float *)mapped;

    g_fir_vk3d.initialized = 1;
    fir_vk3d_camera(0ULL, 2000ULL, 6000ULL, 0ULL, 0ULL);

    printf("[Vulkan3D] GPU: %s (Vulkan %u.%u.%u, %ux%u swapchain, %u images)\n",
           g_fir_vk3d.props.deviceName,
           (unsigned)FIR_VK_VER_MAJOR(g_fir_vk3d.props.apiVersion),
           (unsigned)FIR_VK_VER_MINOR(g_fir_vk3d.props.apiVersion),
           (unsigned)FIR_VK_VER_PATCH(g_fir_vk3d.props.apiVersion),
           (unsigned)g_fir_vk3d.swap_w, (unsigned)g_fir_vk3d.swap_h,
           (unsigned)g_fir_vk3d.swap_img_count);
    fflush(stdout);
    return 1ULL;
}

uint64_t fir_vk3d_begin(uint64_t sky_rgb) {
    if (!g_fir_vk3d.initialized) return 0ULL;
    g_fir_vk3d.vert_count = 0;
    g_fir_vk3d.hud_vert_count = 0;
    g_fir_vk3d.batch_count = 0;
    g_fir_vk3d.hud_batch_count = 0;
    g_fir_vk3d.cur_tex = 0;
    g_fir_vk3d.cur_blend = 0;

    uint32_t rgb = (uint32_t)(sky_rgb & 0xFFFFFFU);
    g_fir_vk3d.clear_r = (float)((rgb >> 16) & 0xFFU) / 255.0f;
    g_fir_vk3d.clear_g = (float)((rgb >> 8)  & 0xFFU) / 255.0f;
    g_fir_vk3d.clear_b = (float)(rgb & 0xFFU) / 255.0f;

    if (g_fir_vk3d.sdl_poll_event) {
        uint8_t ev[64];
        while (g_fir_vk3d.sdl_poll_event(ev)) {
            uint32_t ev_type = 0;
            memcpy(&ev_type, ev, sizeof(ev_type));
            if (ev_type == 0x100U) {
                g_fir_vk3d.quit = 1;
            } else if (ev_type == 0x200U) {
                /* SDL_WINDOWEVENT: event@12 (u8), data1@16 (i32 w), data2@20 (i32 h) */
                uint8_t wev = ev[12];
                if (wev == 5U || wev == 6U) { /* RESIZED / SIZE_CHANGED */
                    int32_t nw = 0, nh = 0;
                    memcpy(&nw, ev + 16, sizeof(nw));
                    memcpy(&nh, ev + 20, sizeof(nh));
                    if (nw > 0 && nh > 0) {
                        g_fir_vk3d.cur_w = (uint32_t)nw;
                        g_fir_vk3d.cur_h = (uint32_t)nh;
                        g_fir_vk3d.need_recreate = 1;
                    }
                } else if (wev == 14U) { /* SDL_WINDOWEVENT_CLOSE */
                    g_fir_vk3d.quit = 1;
                }
            } else if (ev_type == 0x300U || ev_type == 0x301U) {
                /* SDL_KEYDOWN (0x300) / SDL_KEYUP (0x301): keysym.sym at offset 20 */
                int32_t sym = 0;
                memcpy(&sym, ev + 20, sizeof(sym));
                uint8_t pressed = (ev_type == 0x300U) ? 1U : 0U;
                if (sym >= 0 && sym < 256) {
                    g_fir_vk3d.key_down[sym] = pressed;
                    if (sym >= 'a' && sym <= 'z') {
                        g_fir_vk3d.key_down[sym - 32] = pressed;
                    } else if (sym >= 'A' && sym <= 'Z') {
                        g_fir_vk3d.key_down[sym + 32] = pressed;
                    }
                }
                if (sym == 27 && pressed) {
                    g_fir_vk3d.quit = 1;
                }
            } else if (ev_type == 0x400U) {
                /* SDL_MOUSEMOTION: state@16, x@20, y@24 */
                uint32_t st_mask = 0;
                int32_t mx = 0, my = 0;
                memcpy(&st_mask, ev + 16, sizeof(st_mask));
                memcpy(&mx, ev + 20, sizeof(mx));
                memcpy(&my, ev + 24, sizeof(my));
                g_fir_vk3d.mouse_x = mx;
                g_fir_vk3d.mouse_y = my;
                g_fir_vk3d.mouse_btn = (int32_t)(st_mask & 0x7U);
            } else if (ev_type == 0x401U || ev_type == 0x402U) {
                /* SDL_MOUSEBUTTONDOWN (0x401) / SDL_MOUSEBUTTONUP (0x402): button@16, x@20, y@24 */
                uint8_t btn = ev[16];
                int32_t mx = 0, my = 0;
                memcpy(&mx, ev + 20, sizeof(mx));
                memcpy(&my, ev + 24, sizeof(my));
                g_fir_vk3d.mouse_x = mx;
                g_fir_vk3d.mouse_y = my;
                if (btn >= 1U && btn <= 3U) {
                    int32_t bit = 1 << (btn - 1U);
                    if (ev_type == 0x401U) {
                        g_fir_vk3d.mouse_btn |= bit;
                    } else {
                        g_fir_vk3d.mouse_btn &= ~bit;
                    }
                }
            }
        }
    }
    if (g_fir_vk3d.sdl_get_mouse) {
        int mx = 0, my = 0;
        uint32_t mask = g_fir_vk3d.sdl_get_mouse(&mx, &my);
        g_fir_vk3d.mouse_x = (int32_t)mx;
        g_fir_vk3d.mouse_y = (int32_t)my;
        g_fir_vk3d.mouse_btn = (int32_t)(mask & 0x7U);
    }
    if (g_fir_vk3d.sdl_get_kbd) {
        int numkeys = 0;
        const uint8_t *st = g_fir_vk3d.sdl_get_kbd(&numkeys);
        if (st && 41 < numkeys && st[41]) {
            g_fir_vk3d.quit = 1;
        }
    }
    return g_fir_vk3d.quit ? 0ULL : 1ULL;
}

#define FIR_VK3D_WRITE_VERT(dst, px, py, pz, cr, cg, cb, tu, tv, nx, ny, nz) \
    do { \
        (dst)[0] = (px); (dst)[1] = (py); (dst)[2]  = (pz); \
        (dst)[3] = (cr); (dst)[4] = (cg); (dst)[5]  = (cb); \
        (dst)[6] = (tu); (dst)[7] = (tv); \
        (dst)[8] = (nx); (dst)[9] = (ny); (dst)[10] = (nz); \
        (dst) += FIR_VK3D_VERT_FLOATS; \
    } while (0)

#define FIR_VK3D_WRITE_QUAD(dst, ax, ay, az, bx, by, bz, cx_, cy_, cz_, dx, dy, dz, cr, cg, cb, nx, ny, nz) \
    do { \
        FIR_VK3D_WRITE_VERT((dst), (ax),  (ay),  (az),  (cr), (cg), (cb), 0.0f, 1.0f, (nx), (ny), (nz)); \
        FIR_VK3D_WRITE_VERT((dst), (bx),  (by),  (bz),  (cr), (cg), (cb), 1.0f, 1.0f, (nx), (ny), (nz)); \
        FIR_VK3D_WRITE_VERT((dst), (cx_), (cy_), (cz_), (cr), (cg), (cb), 1.0f, 0.0f, (nx), (ny), (nz)); \
        FIR_VK3D_WRITE_VERT((dst), (ax),  (ay),  (az),  (cr), (cg), (cb), 0.0f, 1.0f, (nx), (ny), (nz)); \
        FIR_VK3D_WRITE_VERT((dst), (cx_), (cy_), (cz_), (cr), (cg), (cb), 1.0f, 0.0f, (nx), (ny), (nz)); \
        FIR_VK3D_WRITE_VERT((dst), (dx),  (dy),  (dz),  (cr), (cg), (cb), 0.0f, 0.0f, (nx), (ny), (nz)); \
    } while (0)

static uint32_t fir_vk3d_emit_line_f(
    uint32_t vc,
    float p1x, float p1y, float p1z, float r1, float g1, float b1,
    float p2x, float p2y, float p2z, float r2, float g2, float b2,
    float hw
) {
    if (vc + 12U > FIR_VK3D_3D_MAX_VERTS) return vc;
    float dx = p2x - p1x, dy = p2y - p1y, dz = p2z - p1z;
    float dlen = sqrtf(dx * dx + dy * dy + dz * dz);
    if (dlen < 1e-6f) return vc;
    dx /= dlen; dy /= dlen; dz /= dlen;

    float upx = 0.0f, upy = 1.0f, upz = 0.0f;
    if (fabsf(dy) > 0.9f) { upx = 1.0f; upy = 0.0f; }

    float ux = dy * upz - dz * upy;
    float uy = dz * upx - dx * upz;
    float uz = dx * upy - dy * upx;
    float ulen = sqrtf(ux * ux + uy * uy + uz * uz);
    if (ulen < 1e-6f) return vc;
    ux = (ux / ulen) * hw;
    uy = (uy / ulen) * hw;
    uz = (uz / ulen) * hw;

    float vx = dy * uz - dz * uy;
    float vy = dz * ux - dx * uz;
    float vz = dx * uy - dy * ux;
    float vlen = sqrtf(vx * vx + vy * vy + vz * vz);
    if (vlen > 1e-6f) {
        vx = (vx / vlen) * hw;
        vy = (vy / vlen) * hw;
        vz = (vz / vlen) * hw;
    }

    float *dst = g_fir_vk3d.vb_ptr + (size_t)vc * FIR_VK3D_VERT_FLOATS;
    /* Crossed ribbon quad 1 (along U) */
    FIR_VK3D_WRITE_VERT(dst, p1x - ux, p1y - uy, p1z - uz, r1, g1, b1, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p1x + ux, p1y + uy, p1z + uz, r1, g1, b1, 1.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p2x + ux, p2y + uy, p2z + uz, r2, g2, b2, 1.0f, 1.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p1x - ux, p1y - uy, p1z - uz, r1, g1, b1, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p2x + ux, p2y + uy, p2z + uz, r2, g2, b2, 1.0f, 1.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p2x - ux, p2y - uy, p2z - uz, r2, g2, b2, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f);
    /* Crossed ribbon quad 2 (along V) */
    FIR_VK3D_WRITE_VERT(dst, p1x - vx, p1y - vy, p1z - vz, r1, g1, b1, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p1x + vx, p1y + vy, p1z + vz, r1, g1, b1, 1.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p2x + vx, p2y + vy, p2z + vz, r2, g2, b2, 1.0f, 1.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p1x - vx, p1y - vy, p1z - vz, r1, g1, b1, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p2x + vx, p2y + vy, p2z + vz, r2, g2, b2, 1.0f, 1.0f, 0.0f, 1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, p2x - vx, p2y - vy, p2z - vz, r2, g2, b2, 0.0f, 1.0f, 0.0f, 1.0f, 0.0f);
    return vc + 12U;
}

static void fir_vk3d_finalize_3d_tris(uint32_t start_vc, uint32_t added_verts) {
    if (added_verts < 3U) {
        g_fir_vk3d.vert_count = start_vc;
        return;
    }

    float *base = g_fir_vk3d.vb_ptr + (size_t)start_vc * FIR_VK3D_VERT_FLOATS;
    uint32_t tri_verts = added_verts - (added_verts % 3U);

    /* Optional back-face culling (CCW front-face test against camera eye) */
    if (g_fir_vk3d_cull_mode != 0) {
        float camx = (float)((double)(int64_t)g_fir_vk3d.cam_x * 0.001);
        float camy = (float)((double)(int64_t)g_fir_vk3d.cam_y * 0.001);
        float camz = (float)((double)(int64_t)g_fir_vk3d.cam_z * 0.001);
        uint32_t kept = 0U;
        for (uint32_t i = 0; i < tri_verts; i += 3U) {
            const float *v0 = base + (size_t)(i + 0U) * FIR_VK3D_VERT_FLOATS;
            const float *v1 = base + (size_t)(i + 1U) * FIR_VK3D_VERT_FLOATS;
            const float *v2 = base + (size_t)(i + 2U) * FIR_VK3D_VERT_FLOATS;
            float e1x = v1[0] - v0[0], e1y = v1[1] - v0[1], e1z = v1[2] - v0[2];
            float e2x = v2[0] - v0[0], e2y = v2[1] - v0[1], e2z = v2[2] - v0[2];
            float nx = e1y * e2z - e1z * e2y;
            float ny = e1z * e2x - e1x * e2z;
            float nz = e1x * e2y - e1y * e2x;
            float vx = camx - v0[0], vy = camy - v0[1], vz = camz - v0[2];
            if (nx * vx + ny * vy + nz * vz > 0.0f) {
                if (kept != i) {
                    memmove(base + (size_t)kept * FIR_VK3D_VERT_FLOATS,
                            v0,
                            3U * FIR_VK3D_VERT_FLOATS * sizeof(float));
                }
                kept += 3U;
            }
        }
        tri_verts = kept;
    }

    if (tri_verts == 0U) {
        g_fir_vk3d.vert_count = start_vc;
        return;
    }

    /* Optional wireframe mode: emit triangle edges as 3D ribbon lines (100% GPU-safe) */
    if (g_fir_vk3d_wireframe != 0) {
        size_t copy_bytes = (size_t)tri_verts * FIR_VK3D_VERT_FLOATS * sizeof(float);
        float *tmp = (float *)malloc(copy_bytes);
        if (tmp) {
            memcpy(tmp, base, copy_bytes);
            uint32_t vc = start_vc;
            for (uint32_t i = 0; i < tri_verts; i += 3U) {
                const float *v0 = tmp + (size_t)(i + 0U) * FIR_VK3D_VERT_FLOATS;
                const float *v1 = tmp + (size_t)(i + 1U) * FIR_VK3D_VERT_FLOATS;
                const float *v2 = tmp + (size_t)(i + 2U) * FIR_VK3D_VERT_FLOATS;
                vc = fir_vk3d_emit_line_f(vc, v0[0], v0[1], v0[2], v0[3], v0[4], v0[5],
                                              v1[0], v1[1], v1[2], v1[3], v1[4], v1[5], 0.012f);
                vc = fir_vk3d_emit_line_f(vc, v1[0], v1[1], v1[2], v1[3], v1[4], v1[5],
                                              v2[0], v2[1], v2[2], v2[3], v2[4], v2[5], 0.012f);
                vc = fir_vk3d_emit_line_f(vc, v2[0], v2[1], v2[2], v2[3], v2[4], v2[5],
                                              v0[0], v0[1], v0[2], v0[3], v0[4], v0[5], 0.012f);
                if (vc + 12U > FIR_VK3D_3D_MAX_VERTS) break;
            }
            free(tmp);
            g_fir_vk3d.vert_count = vc;
            fir_vk3d_record_batch(start_vc, vc - start_vc);
            return;
        }
    }

    g_fir_vk3d.vert_count = start_vc + tri_verts;
    fir_vk3d_record_batch(start_vc, tri_verts);
}

uint64_t fir_vk3d_box(
    uint64_t x, uint64_t y, uint64_t z,
    uint64_t sx, uint64_t sy, uint64_t sz,
    uint64_t color
) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0ULL;
    uint32_t vc = g_fir_vk3d.vert_count;
    if (vc + 36U > FIR_VK3D_3D_MAX_VERTS) return 0ULL;

    float cx = (float)((double)(int64_t)x * 0.001);
    float cy = (float)((double)(int64_t)y * 0.001);
    float cz = (float)((double)(int64_t)z * 0.001);
    float hx = (float)((double)(int64_t)sx * 0.0005);
    float hy = (float)((double)(int64_t)sy * 0.0005);
    float hz = (float)((double)(int64_t)sz * 0.0005);
    if (hx <= 0.0f || hy <= 0.0f || hz <= 0.0f) return 0ULL;

    /* Precompute multi-light shaded face (r, g, b) triples once per box */
    uint32_t rgb = (uint32_t)(color & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float br = (float)((rgb >> 16) & 0xFFU) * inv255;
    float bg = (float)((rgb >> 8)  & 0xFFU) * inv255;
    float bb = (float)(rgb & 0xFFU) * inv255;

    float rt, gt, bt, rb, gb, bbt, rf, gf, bf, rk, gk, bk, rr, gr, brr, rl, gl, bl;
    fir_vk3d_shade_vertex(cx, cy + hy, cz,  0.0f,  1.0f,  0.0f, br, bg, bb, &rt, &gt, &bt);
    fir_vk3d_shade_vertex(cx, cy - hy, cz,  0.0f, -1.0f,  0.0f, br, bg, bb, &rb, &gb, &bbt);
    fir_vk3d_shade_vertex(cx, cy, cz + hz,  0.0f,  0.0f,  1.0f, br, bg, bb, &rf, &gf, &bf);
    fir_vk3d_shade_vertex(cx, cy, cz - hz,  0.0f,  0.0f, -1.0f, br, bg, bb, &rk, &gk, &bk);
    fir_vk3d_shade_vertex(cx + hx, cy, cz,  1.0f,  0.0f,  0.0f, br, bg, bb, &rr, &gr, &brr);
    fir_vk3d_shade_vertex(cx - hx, cy, cz, -1.0f,  0.0f,  0.0f, br, bg, bb, &rl, &gl, &bl);

    float x0 = cx - hx, x1 = cx + hx;
    float y0 = cy - hy, y1 = cy + hy;
    float z0 = cz - hz, z1 = cz + hz;

    float *dst = g_fir_vk3d.vb_ptr + (size_t)vc * FIR_VK3D_VERT_FLOATS;
    /* Top (+Y) */
    FIR_VK3D_WRITE_QUAD(dst, x0, y1, z0, x0, y1, z1, x1, y1, z1, x1, y1, z0, rt, gt, bt, 0.0f, 1.0f, 0.0f);
    /* Bottom (-Y) */
    FIR_VK3D_WRITE_VERT(dst, x0, y0, z0, rb, gb, bbt, 0.0f, 0.0f, 0.0f, -1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, x1, y0, z1, rb, gb, bbt, 1.0f, 1.0f, 0.0f, -1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, x0, y0, z1, rb, gb, bbt, 0.0f, 1.0f, 0.0f, -1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, x0, y0, z0, rb, gb, bbt, 0.0f, 0.0f, 0.0f, -1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, x1, y0, z0, rb, gb, bbt, 1.0f, 0.0f, 0.0f, -1.0f, 0.0f);
    FIR_VK3D_WRITE_VERT(dst, x1, y0, z1, rb, gb, bbt, 1.0f, 1.0f, 0.0f, -1.0f, 0.0f);
    /* Front (+Z) */
    FIR_VK3D_WRITE_QUAD(dst, x0, y0, z1, x1, y0, z1, x1, y1, z1, x0, y1, z1, rf, gf, bf, 0.0f, 0.0f, 1.0f);
    /* Back (-Z) */
    FIR_VK3D_WRITE_QUAD(dst, x1, y0, z0, x0, y0, z0, x0, y1, z0, x1, y1, z0, rk, gk, bk, 0.0f, 0.0f, -1.0f);
    /* Right (+X) */
    FIR_VK3D_WRITE_QUAD(dst, x1, y0, z1, x1, y0, z0, x1, y1, z0, x1, y1, z1, rr, gr, brr, 1.0f, 0.0f, 0.0f);
    /* Left (-X) */
    FIR_VK3D_WRITE_QUAD(dst, x0, y0, z0, x0, y0, z1, x0, y1, z1, x0, y1, z0, rl, gl, bl, -1.0f, 0.0f, 0.0f);

    fir_vk3d_finalize_3d_tris(vc, 36U);
    return 1ULL;
}

uint64_t fir_vk3d_cube(uint64_t x, uint64_t y, uint64_t z, uint64_t color) {
    return fir_vk3d_box(x, y, z, 1000ULL, 1000ULL, 1000ULL, color);
}

static const uint8_t FIR_VK3D_FONT_5X7[10][7] = {
    { 0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E }, /* 0 */
    { 0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E }, /* 1 */
    { 0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F }, /* 2 */
    { 0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E }, /* 3 */
    { 0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02 }, /* 4 */
    { 0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E }, /* 5 */
    { 0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E }, /* 6 */
    { 0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08 }, /* 7 */
    { 0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E }, /* 8 */
    { 0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C }  /* 9 */
};

static uint64_t fir_vk3d_now_ns(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64() * 1000000ULL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

uint64_t fir_vk3d_hud_rect(uint64_t x_arg, uint64_t y_arg, uint64_t w_arg, uint64_t h_arg, uint64_t rgb_arg) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0ULL;
    if (g_fir_vk3d.swap_w == 0U || g_fir_vk3d.swap_h == 0U) return 0ULL;
    uint32_t hc = g_fir_vk3d.hud_vert_count;
    if (hc + 6U > FIR_VK3D_HUD_MAX_VERTS) return 0ULL;

    int64_t px = (int64_t)x_arg;
    int64_t py = (int64_t)y_arg;
    int64_t pw = (int64_t)w_arg;
    int64_t ph = (int64_t)h_arg;
    if (pw <= 0 || ph <= 0) return 0ULL;

    float inv_w = 2.0f / (float)g_fir_vk3d.swap_w;
    float inv_h = 2.0f / (float)g_fir_vk3d.swap_h;
    float x0 = (float)px * inv_w - 1.0f;
    float y0 = (float)py * inv_h - 1.0f;
    float x1 = (float)(px + pw) * inv_w - 1.0f;
    float y1 = (float)(py + ph) * inv_h - 1.0f;

    /* Layer HUD quads in draw order near z=0.001 so later rects (digits/highlights) pass VK_COMPARE_OP_LESS */
    uint32_t rect_idx = hc / 6U;
    float z = 0.001f - (float)rect_idx * 0.0000003f;
    if (z < 0.00001f) z = 0.00001f;

    uint32_t rgb = (uint32_t)(rgb_arg & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float r = (float)((rgb >> 16) & 0xFFU) * inv255;
    float g = (float)((rgb >> 8)  & 0xFFU) * inv255;
    float b = (float)(rgb & 0xFFU) * inv255;

    float *dst = g_fir_vk3d.vb_ptr + (size_t)(FIR_VK3D_3D_MAX_VERTS + hc) * FIR_VK3D_VERT_FLOATS;
    FIR_VK3D_WRITE_QUAD(dst, x0, y0, z, x1, y0, z, x1, y1, z, x0, y1, z, r, g, b, 0.0f, 0.0f, 1.0f);

    g_fir_vk3d.hud_vert_count = hc + 6U;
    fir_vk3d_record_hud_batch(hc, 6U, 0, 0U);
    return 1ULL;
}

uint64_t fir_vk3d_hud_num(uint64_t x_arg, uint64_t y_arg, uint64_t val, uint64_t rgb_arg) {
    if (!g_fir_vk3d.initialized) return 0ULL;
    int32_t x = (int32_t)(int64_t)x_arg;
    int32_t y = (int32_t)(int64_t)y_arg;
    int digits[20];
    int n = 0;
    if (val == 0ULL) {
        digits[n++] = 0;
    } else {
        uint64_t v = val;
        while (v > 0ULL && n < 20) {
            digits[n++] = (int)(v % 10ULL);
            v /= 10ULL;
        }
    }
    int32_t cx = x;
    for (int i = n - 1; i >= 0; i--) {
        int d = digits[i];
        if (d >= 0 && d <= 9) {
            for (int r = 0; r < 7; r++) {
                uint8_t bits = FIR_VK3D_FONT_5X7[d][r];
                for (int col = 0; col < 5; col++) {
                    if (bits & (1U << (4 - col))) {
                        (void)fir_vk3d_hud_rect(
                            (uint64_t)(int64_t)(cx + col * 2),
                            (uint64_t)(int64_t)(y + r * 2),
                            2ULL, 2ULL, rgb_arg);
                    }
                }
            }
        }
        cx += 12;
    }
    return 1ULL;
}

uint64_t fir_vk3d_fps(void) {
    if (!g_fir_vk3d.initialized) return 0ULL;
    return g_fir_vk3d.fps_current;
}

uint64_t fir_vk3d_present(void) {
    if (!g_fir_vk3d.initialized) return 0ULL;

    if (g_fir_vk3d.need_recreate) {
        if (!fir_vk3d_recreate_swapchain()) {
            return 1ULL; /* Minimized window: skip frame cleanly */
        }
    }

    g_fir_vk3d.vkWaitForFences(g_fir_vk3d.device, 1, &g_fir_vk3d.in_flight_fence, 1U, ~0ULL);

    uint32_t img_idx = 0;
    FirVkResult acq = g_fir_vk3d.vkAcquireNextImageKHR(
        g_fir_vk3d.device, g_fir_vk3d.swapchain, ~0ULL,
        g_fir_vk3d.img_avail_sem, 0, &img_idx);
    if (acq == FIR_VK_ERROR_OUT_OF_DATE_KHR) {
        (void)fir_vk3d_recreate_swapchain();
        return 1ULL;
    }
    if (acq == FIR_VK_SUBOPTIMAL_KHR) {
        g_fir_vk3d.need_recreate = 1;
    } else if (acq != FIR_VK_SUCCESS) {
        return 0ULL;
    }
    if (img_idx >= g_fir_vk3d.swap_img_count) {
        return 0ULL;
    }

    g_fir_vk3d.vkResetFences(g_fir_vk3d.device, 1, &g_fir_vk3d.in_flight_fence);

    const char *dump_path = getenv("JUDECCA_VK_DUMP_PPM");
    int do_dump = (dump_path && dump_path[0] != '\0' && !g_fir_vk3d.dump_done &&
                   g_fir_vk3d.frame_count == 5ULL && g_fir_vk3d.can_transfer_src);

    FirVkBuffer stg_buf = 0;
    FirVkDeviceMemory stg_mem = 0;
    FirVkDeviceSize stg_size = (FirVkDeviceSize)g_fir_vk3d.swap_w * (FirVkDeviceSize)g_fir_vk3d.swap_h * 4ULL;
    if (do_dump) {
        FirVkBufferCreateInfo bci;
        memset(&bci, 0, sizeof(bci));
        bci.sType = FIR_VK_STYPE_BUFFER_CREATE_INFO;
        bci.size = stg_size;
        bci.usage = FIR_VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        bci.sharingMode = FIR_VK_SHARING_MODE_EXCLUSIVE;
        if (g_fir_vk3d.vkCreateBuffer(g_fir_vk3d.device, &bci, NULL, &stg_buf) == FIR_VK_SUCCESS) {
            FirVkMemoryRequirements req;
            memset(&req, 0, sizeof(req));
            g_fir_vk3d.vkGetBufferMemoryRequirements(g_fir_vk3d.device, stg_buf, &req);
            int mi = fir_vk3d_find_mem_type(
                req.memoryTypeBits,
                FIR_VK_MEM_PROP_HOST_VISIBLE_BIT | FIR_VK_MEM_PROP_HOST_COHERENT_BIT);
            if (mi >= 0) {
                FirVkMemoryAllocateInfo mai;
                memset(&mai, 0, sizeof(mai));
                mai.sType = FIR_VK_STYPE_MEMORY_ALLOCATE_INFO;
                mai.allocationSize = req.size;
                mai.memoryTypeIndex = (uint32_t)mi;
                if (g_fir_vk3d.vkAllocateMemory(g_fir_vk3d.device, &mai, NULL, &stg_mem) != FIR_VK_SUCCESS ||
                    g_fir_vk3d.vkBindBufferMemory(g_fir_vk3d.device, stg_buf, stg_mem, 0) != FIR_VK_SUCCESS) {
                    if (stg_mem) g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);
                    g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
                    stg_buf = 0; stg_mem = 0; do_dump = 0;
                }
            } else {
                g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
                stg_buf = 0; do_dump = 0;
            }
        } else {
            do_dump = 0;
        }
    }

    g_fir_vk3d.vkResetCommandBuffer(g_fir_vk3d.cmd_buf, 0);
    FirVkCommandBufferBeginInfo cbi = {
        FIR_VK_STYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, 0, NULL
    };
    g_fir_vk3d.vkBeginCommandBuffer(g_fir_vk3d.cmd_buf, &cbi);

    FirVkClearValue clears[2];
    clears[0].color.float32[0] = g_fir_vk3d.clear_r;
    clears[0].color.float32[1] = g_fir_vk3d.clear_g;
    clears[0].color.float32[2] = g_fir_vk3d.clear_b;
    clears[0].color.float32[3] = 1.0f;
    clears[1].depthStencil.depth = 1.0f;
    clears[1].depthStencil.stencil = 0;

    FirVkRenderPassBeginInfo rpbi;
    rpbi.sType = FIR_VK_STYPE_RENDER_PASS_BEGIN_INFO;
    rpbi.pNext = NULL;
    rpbi.renderPass = g_fir_vk3d.render_pass;
    rpbi.framebuffer = g_fir_vk3d.framebuffers[img_idx];
    rpbi.renderArea.offset.x = 0;
    rpbi.renderArea.offset.y = 0;
    rpbi.renderArea.extent.width = g_fir_vk3d.swap_w;
    rpbi.renderArea.extent.height = g_fir_vk3d.swap_h;
    rpbi.clearValueCount = 2;
    rpbi.pClearValues = clears;

    g_fir_vk3d.vkCmdBeginRenderPass(g_fir_vk3d.cmd_buf, &rpbi, FIR_VK_SUBPASS_CONTENTS_INLINE);
    g_fir_vk3d.vkCmdBindPipeline(g_fir_vk3d.cmd_buf, FIR_VK_PIPELINE_BIND_POINT_GRAPHICS, g_fir_vk3d.pipeline);

    FirVkViewport vp = { 0.0f, 0.0f, (float)g_fir_vk3d.swap_w, (float)g_fir_vk3d.swap_h, 0.0f, 1.0f };
    FirVkRect2D sc = { { 0, 0 }, { g_fir_vk3d.swap_w, g_fir_vk3d.swap_h } };
    g_fir_vk3d.vkCmdSetViewport(g_fir_vk3d.cmd_buf, 0, 1, &vp);
    g_fir_vk3d.vkCmdSetScissor(g_fir_vk3d.cmd_buf, 0, 1, &sc);
    if (g_fir_vk3d_sky_enabled || g_fir_vk3d.vert_count > 0U || g_fir_vk3d.hud_vert_count > 0U) {
        static const float id_mvp[16] = {
            1.0f, 0.0f, 0.0f, 0.0f,
            0.0f, 1.0f, 0.0f, 0.0f,
            0.0f, 0.0f, 1.0f, 0.0f,
            0.0f, 0.0f, 0.0f, 1.0f
        };
        FirVkDeviceSize off0 = 0;
        g_fir_vk3d.vkCmdBindVertexBuffers(g_fir_vk3d.cmd_buf, 0, 1, &g_fir_vk3d.vb_buf, &off0);
        int last_pipe_mode = 0; /* 0 = opaque, 1 = src_alpha blend, 2 = const_alpha blend */
        int32_t last_tex = -1;

        /* Background procedural sky gradient pass (NDC quad at z=0.9999, depthWrite=FALSE) */
        if (g_fir_vk3d_sky_enabled && g_fir_vk3d.vb_ptr) {
            float *sdst = g_fir_vk3d.vb_ptr + (size_t)FIR_VK3D_SKY_BASE_VERT * FIR_VK3D_VERT_FLOATS;
            const float sz = 0.9999f;
            float tr = g_fir_vk3d_sky_top[0], tg = g_fir_vk3d_sky_top[1], tb = g_fir_vk3d_sky_top[2];
            float hr = g_fir_vk3d_sky_hor[0], hg = g_fir_vk3d_sky_hor[1], hb = g_fir_vk3d_sky_hor[2];
            float br = g_fir_vk3d_sky_bot[0], bg = g_fir_vk3d_sky_bot[1], bb = g_fir_vk3d_sky_bot[2];
            /* Upper sky band: top (y=-1) -> horizon (y=0) */
            FIR_VK3D_WRITE_VERT(sdst, -1.0f, -1.0f, sz, tr, tg, tb, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst,  1.0f, -1.0f, sz, tr, tg, tb, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst,  1.0f,  0.0f, sz, hr, hg, hb, 1.0f, 0.5f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst, -1.0f, -1.0f, sz, tr, tg, tb, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst,  1.0f,  0.0f, sz, hr, hg, hb, 1.0f, 0.5f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst, -1.0f,  0.0f, sz, hr, hg, hb, 0.0f, 0.5f, 0.0f, 0.0f, 1.0f);
            /* Lower ground band: horizon (y=0) -> bottom (y=+1) */
            FIR_VK3D_WRITE_VERT(sdst, -1.0f,  0.0f, sz, hr, hg, hb, 0.0f, 0.5f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst,  1.0f,  0.0f, sz, hr, hg, hb, 1.0f, 0.5f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst,  1.0f,  1.0f, sz, br, bg, bb, 1.0f, 1.0f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst, -1.0f,  0.0f, sz, hr, hg, hb, 0.0f, 0.5f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst,  1.0f,  1.0f, sz, br, bg, bb, 1.0f, 1.0f, 0.0f, 0.0f, 1.0f);
            FIR_VK3D_WRITE_VERT(sdst, -1.0f,  1.0f, sz, br, bg, bb, 0.0f, 1.0f, 0.0f, 0.0f, 1.0f);

            g_fir_vk3d.vkCmdBindPipeline(
                g_fir_vk3d.cmd_buf, FIR_VK_PIPELINE_BIND_POINT_GRAPHICS, g_fir_vk3d.pipeline_blend);
            last_pipe_mode = 1;
            FirVkDescriptorSet ds0 = g_fir_vk3d.textures[0].desc_set;
            g_fir_vk3d.vkCmdBindDescriptorSets(
                g_fir_vk3d.cmd_buf, FIR_VK_PIPELINE_BIND_POINT_GRAPHICS,
                g_fir_vk3d.pipe_layout, 0, 1, &ds0, 0, NULL);
            last_tex = 0;
            g_fir_vk3d.vkCmdPushConstants(
                g_fir_vk3d.cmd_buf, g_fir_vk3d.pipe_layout,
                FIR_VK_SHADER_STAGE_VERTEX_BIT, 0, 64, id_mvp);
            g_fir_vk3d.vkCmdDraw(g_fir_vk3d.cmd_buf, FIR_VK3D_SKY_MAX_VERTS, 1, FIR_VK3D_SKY_BASE_VERT, 0);
        }

        if (g_fir_vk3d.vert_count > 0U) {
            g_fir_vk3d.vkCmdPushConstants(
                g_fir_vk3d.cmd_buf, g_fir_vk3d.pipe_layout,
                FIR_VK_SHADER_STAGE_VERTEX_BIT, 0, 64, g_fir_vk3d.mvp);
            for (uint32_t bi = 0; bi < g_fir_vk3d.batch_count; bi++) {
                const FirVk3dBatch *b = &g_fir_vk3d.batches[bi];
                if (b->vert_count == 0U) continue;
                int want_mode = 0;
                if (b->blend) {
                    want_mode = (b->alpha < 0.999f) ? 2 : 1;
                }
                if (want_mode != last_pipe_mode) {
                    FirVkPipeline p = (want_mode == 2) ? g_fir_vk3d.pipeline_blend_const
                                    : (want_mode == 1) ? g_fir_vk3d.pipeline_blend
                                                       : g_fir_vk3d.pipeline;
                    g_fir_vk3d.vkCmdBindPipeline(
                        g_fir_vk3d.cmd_buf, FIR_VK_PIPELINE_BIND_POINT_GRAPHICS, p);
                    last_pipe_mode = want_mode;
                }
                if (want_mode == 2 && g_fir_vk3d.vkCmdSetBlendConstants) {
                    float bc[4] = { b->alpha, b->alpha, b->alpha, b->alpha };
                    g_fir_vk3d.vkCmdSetBlendConstants(g_fir_vk3d.cmd_buf, bc);
                }
                int32_t th = b->tex_handle;
                if (th < 0 || th > FIR_VK3D_MAX_TEXTURES || !g_fir_vk3d.textures[th].used) {
                    th = 0;
                }
                if (th != last_tex) {
                    FirVkDescriptorSet ds = g_fir_vk3d.textures[th].desc_set;
                    g_fir_vk3d.vkCmdBindDescriptorSets(
                        g_fir_vk3d.cmd_buf, FIR_VK_PIPELINE_BIND_POINT_GRAPHICS,
                        g_fir_vk3d.pipe_layout, 0, 1, &ds, 0, NULL);
                    last_tex = th;
                }
                g_fir_vk3d.vkCmdDraw(g_fir_vk3d.cmd_buf, b->vert_count, 1, b->first_vert, 0);
            }
        }
        if (g_fir_vk3d.hud_vert_count > 0U && g_fir_vk3d.hud_batch_count > 0U) {
            g_fir_vk3d.vkCmdPushConstants(
                g_fir_vk3d.cmd_buf, g_fir_vk3d.pipe_layout,
                FIR_VK_SHADER_STAGE_VERTEX_BIT, 0, 64, id_mvp);
            int last_hblend = -1;
            int32_t last_htex = -1;
            for (uint32_t bi = 0; bi < g_fir_vk3d.hud_batch_count; bi++) {
                const FirVk3dBatch *b = &g_fir_vk3d.hud_batches[bi];
                if (b->vert_count == 0U) continue;
                int want_blend = b->blend ? 1 : 0;
                if (want_blend != last_hblend) {
                    g_fir_vk3d.vkCmdBindPipeline(
                        g_fir_vk3d.cmd_buf, FIR_VK_PIPELINE_BIND_POINT_GRAPHICS,
                        want_blend ? g_fir_vk3d.pipeline_blend : g_fir_vk3d.pipeline);
                    last_hblend = want_blend;
                }
                int32_t th = b->tex_handle;
                if (th < 0 || th > FIR_VK3D_MAX_TEXTURES || !g_fir_vk3d.textures[th].used) {
                    th = 0;
                }
                if (th != last_htex) {
                    FirVkDescriptorSet ds = g_fir_vk3d.textures[th].desc_set;
                    g_fir_vk3d.vkCmdBindDescriptorSets(
                        g_fir_vk3d.cmd_buf, FIR_VK_PIPELINE_BIND_POINT_GRAPHICS,
                        g_fir_vk3d.pipe_layout, 0, 1, &ds, 0, NULL);
                    last_htex = th;
                }
                g_fir_vk3d.vkCmdDraw(
                    g_fir_vk3d.cmd_buf, b->vert_count, 1,
                    FIR_VK3D_3D_MAX_VERTS + b->first_vert, 0);
            }
        }
    }
    g_fir_vk3d.vkCmdEndRenderPass(g_fir_vk3d.cmd_buf);

    if (do_dump) {
        FirVkImageMemoryBarrier to_src;
        memset(&to_src, 0, sizeof(to_src));
        to_src.sType = FIR_VK_STYPE_IMAGE_MEMORY_BARRIER;
        to_src.srcAccessMask = FIR_VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
        to_src.dstAccessMask = FIR_VK_ACCESS_TRANSFER_READ_BIT;
        to_src.oldLayout = FIR_VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        to_src.newLayout = FIR_VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        to_src.srcQueueFamilyIndex = FIR_VK_QUEUE_FAMILY_IGNORED;
        to_src.dstQueueFamilyIndex = FIR_VK_QUEUE_FAMILY_IGNORED;
        to_src.image = g_fir_vk3d.swap_imgs[img_idx];
        to_src.subresourceRange.aspectMask = FIR_VK_IMAGE_ASPECT_COLOR_BIT;
        to_src.subresourceRange.levelCount = 1;
        to_src.subresourceRange.layerCount = 1;
        g_fir_vk3d.vkCmdPipelineBarrier(
            g_fir_vk3d.cmd_buf,
            FIR_VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
            FIR_VK_PIPELINE_STAGE_TRANSFER_BIT,
            0, 0, NULL, 0, NULL, 1, &to_src);

        FirVkBufferImageCopy reg;
        memset(&reg, 0, sizeof(reg));
        reg.imageSubresource.aspectMask = FIR_VK_IMAGE_ASPECT_COLOR_BIT;
        reg.imageSubresource.layerCount = 1;
        reg.imageExtent.width = g_fir_vk3d.swap_w;
        reg.imageExtent.height = g_fir_vk3d.swap_h;
        reg.imageExtent.depth = 1;
        g_fir_vk3d.vkCmdCopyImageToBuffer(
            g_fir_vk3d.cmd_buf, g_fir_vk3d.swap_imgs[img_idx],
            FIR_VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, stg_buf, 1, &reg);

        FirVkImageMemoryBarrier to_pres = to_src;
        to_pres.srcAccessMask = FIR_VK_ACCESS_TRANSFER_READ_BIT;
        to_pres.dstAccessMask = FIR_VK_ACCESS_MEMORY_READ_BIT;
        to_pres.oldLayout = FIR_VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        to_pres.newLayout = FIR_VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
        g_fir_vk3d.vkCmdPipelineBarrier(
            g_fir_vk3d.cmd_buf,
            FIR_VK_PIPELINE_STAGE_TRANSFER_BIT,
            FIR_VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
            0, 0, NULL, 0, NULL, 1, &to_pres);
    }

    g_fir_vk3d.vkEndCommandBuffer(g_fir_vk3d.cmd_buf);

    FirVkFlags wait_stage = FIR_VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    FirVkSubmitInfo sub;
    sub.sType = FIR_VK_STYPE_SUBMIT_INFO;
    sub.pNext = NULL;
    sub.waitSemaphoreCount = 1;
    sub.pWaitSemaphores = &g_fir_vk3d.img_avail_sem;
    sub.pWaitDstStageMask = &wait_stage;
    sub.commandBufferCount = 1;
    sub.pCommandBuffers = &g_fir_vk3d.cmd_buf;
    sub.signalSemaphoreCount = 1;
    sub.pSignalSemaphores = &g_fir_vk3d.render_done_sem;

    if (g_fir_vk3d.vkQueueSubmit(g_fir_vk3d.graphics_queue, 1, &sub, g_fir_vk3d.in_flight_fence) != FIR_VK_SUCCESS) {
        if (stg_buf) g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
        if (stg_mem) g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);
        return 0ULL;
    }

    if (do_dump) {
        g_fir_vk3d.vkWaitForFences(g_fir_vk3d.device, 1, &g_fir_vk3d.in_flight_fence, 1U, ~0ULL);
        void *px = NULL;
        if (g_fir_vk3d.vkMapMemory(g_fir_vk3d.device, stg_mem, 0, stg_size, 0, &px) == FIR_VK_SUCCESS && px) {
            FILE *fp = NULL;
#ifdef _WIN32
            fp = fopen(dump_path, "wb");
#else
            {
                int dump_fd = open(dump_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
                if (dump_fd >= 0) {
                    fp = fdopen(dump_fd, "wb");
                    if (!fp) close(dump_fd);
                }
            }
#endif
            if (fp) {
                fprintf(fp, "P6\n%u %u\n255\n", (unsigned)g_fir_vk3d.swap_w, (unsigned)g_fir_vk3d.swap_h);
                const uint8_t *src = (const uint8_t *)px;
                size_t npix = (size_t)g_fir_vk3d.swap_w * (size_t)g_fir_vk3d.swap_h;
                uint8_t *rgb = (uint8_t *)malloc(npix * 3U);
                if (rgb) {
                    for (size_t i = 0; i < npix; i++) {
                        if (g_fir_vk3d.swap_is_bgra) {
                            rgb[i * 3 + 0] = src[i * 4 + 2];
                            rgb[i * 3 + 1] = src[i * 4 + 1];
                            rgb[i * 3 + 2] = src[i * 4 + 0];
                        } else {
                            rgb[i * 3 + 0] = src[i * 4 + 0];
                            rgb[i * 3 + 1] = src[i * 4 + 1];
                            rgb[i * 3 + 2] = src[i * 4 + 2];
                        }
                    }
                    fwrite(rgb, 1, npix * 3U, fp);
                    free(rgb);
                }
                fclose(fp);
                g_fir_vk3d.dump_done = 1;
                printf("[Vulkan3D] Dumped frame %llu to %s (%ux%u)\n",
                       (unsigned long long)g_fir_vk3d.frame_count, dump_path,
                       (unsigned)g_fir_vk3d.swap_w, (unsigned)g_fir_vk3d.swap_h);
                fflush(stdout);
            }
            g_fir_vk3d.vkUnmapMemory(g_fir_vk3d.device, stg_mem);
        }
        g_fir_vk3d.vkDestroyBuffer(g_fir_vk3d.device, stg_buf, NULL);
        g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, stg_mem, NULL);
    }

    FirVkPresentInfoKHR pi;
    pi.sType = FIR_VK_STYPE_PRESENT_INFO_KHR;
    pi.pNext = NULL;
    pi.waitSemaphoreCount = 1;
    pi.pWaitSemaphores = &g_fir_vk3d.render_done_sem;
    pi.swapchainCount = 1;
    pi.pSwapchains = &g_fir_vk3d.swapchain;
    pi.pImageIndices = &img_idx;
    pi.pResults = NULL;
    FirVkResult pres = g_fir_vk3d.vkQueuePresentKHR(g_fir_vk3d.present_queue, &pi);
    if (pres == FIR_VK_ERROR_OUT_OF_DATE_KHR || pres == FIR_VK_SUBOPTIMAL_KHR) {
        g_fir_vk3d.need_recreate = 1;
        (void)fir_vk3d_recreate_swapchain();
    } else if (pres != FIR_VK_SUCCESS) {
        return 0ULL;
    }

    g_fir_vk3d.frame_count++;
    {
        uint64_t now_ns = fir_vk3d_now_ns();
        if (g_fir_vk3d.fps_window_start_ns == 0ULL) {
            g_fir_vk3d.fps_window_start_ns = now_ns;
            g_fir_vk3d.fps_window_frames = 1ULL;
        } else {
            g_fir_vk3d.fps_window_frames++;
            uint64_t elapsed_ns = (now_ns >= g_fir_vk3d.fps_window_start_ns)
                ? (now_ns - g_fir_vk3d.fps_window_start_ns) : 0ULL;
            if (elapsed_ns >= 250000000ULL) {
                uint64_t fps = (g_fir_vk3d.fps_window_frames * 1000000000ULL + elapsed_ns / 2ULL) / elapsed_ns;
                if (fps == 0ULL && g_fir_vk3d.fps_window_frames > 0ULL) fps = 1ULL;
                g_fir_vk3d.fps_current = fps;
                g_fir_vk3d.fps_window_start_ns = now_ns;
                g_fir_vk3d.fps_window_frames = 0ULL;
            } else if (g_fir_vk3d.fps_current == 0ULL && elapsed_ns > 0ULL) {
                uint64_t fps = (g_fir_vk3d.fps_window_frames * 1000000000ULL + elapsed_ns / 2ULL) / elapsed_ns;
                if (fps == 0ULL) fps = 1ULL;
                g_fir_vk3d.fps_current = fps;
            }
        }
    }
    return 1ULL;
}

uint64_t fir_vk3d_key(uint64_t code) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.sdl_get_kbd) return 0ULL;
    int numkeys = 0;
    const uint8_t *st = g_fir_vk3d.sdl_get_kbd(&numkeys);
    if (!st) return 0ULL;

    int sc = -1;
    switch (code) {
        case 1ULL:  sc = 26; break; /* W */
        case 2ULL:  sc = 22; break; /* S */
        case 3ULL:  sc = 4;  break; /* A */
        case 4ULL:  sc = 7;  break; /* D */
        case 5ULL:  sc = 44; break; /* Space */
        case 6ULL:                  /* Shift (LShift=225 or RShift=229) */
            if ((225 < numkeys && st[225]) || (229 < numkeys && st[229])) return 1ULL;
            return 0ULL;
        case 7ULL:  sc = 80; break; /* Left */
        case 8ULL:  sc = 79; break; /* Right */
        case 9ULL:  sc = 82; break; /* Up */
        case 10ULL: sc = 81; break; /* Down */
        case 11ULL: sc = 30; break; /* 1 */
        case 12ULL: sc = 31; break; /* 2 */
        case 13ULL: sc = 32; break; /* 3 */
        case 14ULL: sc = 33; break; /* 4 */
        case 15ULL: sc = 34; break; /* 5 */
        case 16ULL: sc = 35; break; /* 6 */
        case 27ULL: sc = 41; break; /* ESC */
        default: return 0ULL;
    }
    return (sc >= 0 && sc < numkeys && st[sc]) ? 1ULL : 0ULL;
}

uint64_t fir_vk3d_close(void) {
    fir_vk3d_cleanup();
    fir_vk3d_free_all_meshes();
    return 1ULL;
}

/* =========================================================================
 * Vulkan 3D Engine Upgrades:
 *  - Keyboard & mouse input getters (fir_vk3d_key_down, mouse_x/y/btn)
 *  - Directional lighting (fir_vk3d_light)
 *  - Arbitrary 3D triangle primitive (fir_vk3d_tri)
 *  - Custom SPIR-V shader override (fir_vk3d_load_spirv)
 * ========================================================================= */

static int fir_vk3d_ascii_to_sdl_scancode(int key_ascii) {
    if (key_ascii >= 'a' && key_ascii <= 'z') return 4 + (key_ascii - 'a');
    if (key_ascii >= 'A' && key_ascii <= 'Z') return 4 + (key_ascii - 'A');
    if (key_ascii >= '1' && key_ascii <= '9') return 30 + (key_ascii - '1');
    if (key_ascii == '0') return 39;
    switch (key_ascii) {
        case 13:   return 40; /* Return */
        case 27:   return 41; /* Escape */
        case 8:    return 42; /* Backspace */
        case 9:    return 43; /* Tab */
        case ' ':  return 44; /* Space */
        case '-':  return 45;
        case '=':  return 46;
        case '[':  return 47;
        case ']':  return 48;
        case '\\': return 49;
        case ';':  return 51;
        case '\'': return 52;
        case '`':  return 53;
        case ',':  return 54;
        case '.':  return 55;
        case '/':  return 56;
        default:   return -1;
    }
}

int64_t fir_vk3d_key_down(int64_t key_ascii) {
    if (key_ascii < 0 || key_ascii >= 256) return 0;
    int k = (int)key_ascii;
    if (g_fir_vk3d.key_down[k]) return 1;
    if (k >= 'A' && k <= 'Z' && g_fir_vk3d.key_down[k + 32]) return 1;
    if (k >= 'a' && k <= 'z' && g_fir_vk3d.key_down[k - 32]) return 1;
    if (g_fir_vk3d.initialized && g_fir_vk3d.sdl_get_kbd) {
        int sc = fir_vk3d_ascii_to_sdl_scancode(k);
        if (sc >= 0) {
            int numkeys = 0;
            const uint8_t *st = g_fir_vk3d.sdl_get_kbd(&numkeys);
            if (st && sc < numkeys && st[sc]) return 1;
        }
    }
    return 0;
}

int64_t fir_vk3d_mouse_x(void) {
    return (int64_t)g_fir_vk3d.mouse_x;
}

int64_t fir_vk3d_mouse_y(void) {
    return (int64_t)g_fir_vk3d.mouse_y;
}

int64_t fir_vk3d_mouse_btn(void) {
    return (int64_t)g_fir_vk3d.mouse_btn;
}

int64_t fir_vk3d_light_set(
    int64_t idx,
    int64_t x, int64_t y, int64_t z,
    int64_t rgb, int64_t intensity
) {
    if (idx < 0 || idx > 3) return 0;
    if (intensity <= 0) {
        g_fir_vk3d_lights[idx].active = 0;
        g_fir_vk3d_lights[idx].intensity = 0.0f;
        return 1;
    }
    double dx = (double)x * 0.001;
    double dy = (double)y * 0.001;
    double dz = (double)z * 0.001;
    double len = sqrt(dx * dx + dy * dy + dz * dz);
    if (len < 1e-9) return 0;
    uint32_t c = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    g_fir_vk3d_lights[idx].dir[0] = (float)(dx / len);
    g_fir_vk3d_lights[idx].dir[1] = (float)(dy / len);
    g_fir_vk3d_lights[idx].dir[2] = (float)(dz / len);
    g_fir_vk3d_lights[idx].color[0] = (float)((c >> 16) & 0xFFU) * inv255;
    g_fir_vk3d_lights[idx].color[1] = (float)((c >> 8)  & 0xFFU) * inv255;
    g_fir_vk3d_lights[idx].color[2] = (float)(c & 0xFFU) * inv255;
    g_fir_vk3d_lights[idx].intensity = (float)((double)intensity * 0.001);
    g_fir_vk3d_lights[idx].active = 1;
    return 1;
}

int64_t fir_vk3d_light(int64_t dx_milli, int64_t dy_milli, int64_t dz_milli) {
    return fir_vk3d_light_set(0, dx_milli, dy_milli, dz_milli, 0xFFFFFF, 1000);
}

int64_t fir_vk3d_tri(
    int64_t x0, int64_t y0, int64_t z0,
    int64_t x1, int64_t y1, int64_t z1,
    int64_t x2, int64_t y2, int64_t z2,
    int64_t rgb
) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0;
    uint32_t vc = g_fir_vk3d.vert_count;
    if (vc + 3U > FIR_VK3D_3D_MAX_VERTS) return 0;

    float px0 = (float)((double)x0 * 0.001);
    float py0 = (float)((double)y0 * 0.001);
    float pz0 = (float)((double)z0 * 0.001);
    float px1 = (float)((double)x1 * 0.001);
    float py1 = (float)((double)y1 * 0.001);
    float pz1 = (float)((double)z1 * 0.001);
    float px2 = (float)((double)x2 * 0.001);
    float py2 = (float)((double)y2 * 0.001);
    float pz2 = (float)((double)z2 * 0.001);

    float e1x = px1 - px0, e1y = py1 - py0, e1z = pz1 - pz0;
    float e2x = px2 - px0, e2y = py2 - py0, e2z = pz2 - pz0;
    float nx = e1y * e2z - e1z * e2y;
    float ny = e1z * e2x - e1x * e2z;
    float nz = e1x * e2y - e1y * e2x;
    float nlen = sqrtf(nx * nx + ny * ny + nz * nz);
    float unx = 0.0f, uny = 1.0f, unz = 0.0f;
    if (nlen > 1e-7f) {
        float inv_n = 1.0f / nlen;
        unx = nx * inv_n;
        uny = ny * inv_n;
        unz = nz * inv_n;
    }

    uint32_t c = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float br = (float)((c >> 16) & 0xFFU) * inv255;
    float bg = (float)((c >> 8)  & 0xFFU) * inv255;
    float bb = (float)(c & 0xFFU) * inv255;
    float cr0, cg0, cb0, cr1, cg1, cb1, cr2, cg2, cb2;
    fir_vk3d_shade_vertex(px0, py0, pz0, unx, uny, unz, br, bg, bb, &cr0, &cg0, &cb0);
    fir_vk3d_shade_vertex(px1, py1, pz1, unx, uny, unz, br, bg, bb, &cr1, &cg1, &cb1);
    fir_vk3d_shade_vertex(px2, py2, pz2, unx, uny, unz, br, bg, bb, &cr2, &cg2, &cb2);

    float *dst = g_fir_vk3d.vb_ptr + (size_t)vc * FIR_VK3D_VERT_FLOATS;
    FIR_VK3D_WRITE_VERT(dst, px0, py0, pz0, cr0, cg0, cb0, 0.0f, 1.0f, unx, uny, unz);
    FIR_VK3D_WRITE_VERT(dst, px1, py1, pz1, cr1, cg1, cb1, 1.0f, 1.0f, unx, uny, unz);
    FIR_VK3D_WRITE_VERT(dst, px2, py2, pz2, cr2, cg2, cb2, 0.5f, 0.0f, unx, uny, unz);

    fir_vk3d_finalize_3d_tris(vc, 3U);
    return 1;
}

static uint32_t *fir_vk3d_read_spirv_file(const char *path, size_t *out_size) {
    if (!path || path[0] == '\0' || path[0] == '-' || strstr(path, "..") != NULL || !out_size) {
        return NULL;
    }
#ifdef _WIN32
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 20L || sz > 1048576L || (sz % 4L) != 0) {
        fclose(f);
        return NULL;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    size_t nbytes = (size_t)sz;
    uint32_t *buf = (uint32_t *)malloc(nbytes);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(buf, 1, nbytes, f);
    fclose(f);
    if (got != nbytes) {
        free(buf);
        return NULL;
    }
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 20 || st.st_size > 1048576 || (st.st_size % 4) != 0) {
        close(fd);
        return NULL;
    }
    size_t nbytes = (size_t)st.st_size;
    uint32_t *buf = (uint32_t *)malloc(nbytes);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t got = 0;
    uint8_t *raw = (uint8_t *)buf;
    while (got < nbytes) {
        ssize_t r = read(fd, raw + got, nbytes - got);
        if (r <= 0) {
            free(buf);
            close(fd);
            return NULL;
        }
        got += (size_t)r;
    }
    close(fd);
#endif
    if (buf[0] != 0x07230203U) {
        free(buf);
        return NULL;
    }
    *out_size = nbytes;
    return buf;
}

int64_t fir_vk3d_load_spirv(const char *vert_spv_path, const char *frag_spv_path) {
    size_t vsz = 0, fsz = 0;
    uint32_t *vbuf = fir_vk3d_read_spirv_file(vert_spv_path, &vsz);
    if (!vbuf) return 0;
    uint32_t *fbuf = fir_vk3d_read_spirv_file(frag_spv_path, &fsz);
    if (!fbuf) {
        free(vbuf);
        return 0;
    }
    free(g_fir_vk3d_custom_vert_spv);
    free(g_fir_vk3d_custom_frag_spv);
    g_fir_vk3d_custom_vert_spv  = vbuf;
    g_fir_vk3d_custom_vert_size = vsz;
    g_fir_vk3d_custom_frag_spv  = fbuf;
    g_fir_vk3d_custom_frag_size = fsz;
    return 1;
}

/* =========================================================================
 * JUDECCA FIR v1.5.0 Production 3D Graphics Runtime Extensions:
 *  - Window size queries (fir_vk3d_width, fir_vk3d_height)
 *  - Procedural & file textures (PPM P6, BMP 24/32, TGA 24/32)
 *  - Wavefront .obj 3D mesh loader & transformed renderer
 *  - Alpha blending pipeline toggle (fir_vk3d_blend)
 * ========================================================================= */

uint64_t fir_vk3d_width(void) {
    if (!g_fir_vk3d.initialized) return 0ULL;
    return (uint64_t)g_fir_vk3d.swap_w;
}

uint64_t fir_vk3d_height(void) {
    if (!g_fir_vk3d.initialized) return 0ULL;
    return (uint64_t)g_fir_vk3d.swap_h;
}

int64_t fir_vk3d_blend(int64_t enable) {
    if (!g_fir_vk3d.initialized) return 0;
    g_fir_vk3d.cur_blend = (enable != 0) ? 1U : 0U;
    return 1;
}

static int fir_vk3d_validate_path(const char *path) {
    if (!path || path[0] == '\0') return 0;
    if (path[0] == '-') return 0;
    if (strstr(path, "..") != NULL) return 0;
    return 1;
}

static uint8_t *fir_vk3d_read_safe_file(const char *path, size_t max_bytes, size_t *out_len) {
    if (!fir_vk3d_validate_path(path) || !out_len) return NULL;
#ifdef _WIN32
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz <= 0L || (size_t)sz > max_bytes) { fclose(fp); return NULL; }
    if (fseek(fp, 0, SEEK_SET) != 0) { fclose(fp); return NULL; }
    size_t n = (size_t)sz;
    uint8_t *buf = (uint8_t *)malloc(n + 1U);
    if (!buf) { fclose(fp); return NULL; }
    if (fread(buf, 1, n, fp) != n) { free(buf); fclose(fp); return NULL; }
    fclose(fp);
    buf[n] = 0;
    *out_len = n;
    return buf;
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size > max_bytes) {
        close(fd);
        return NULL;
    }
    size_t n = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(n + 1U);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) {
            free(buf);
            close(fd);
            return NULL;
        }
        got += (size_t)r;
    }
    close(fd);
    buf[n] = 0;
    *out_len = n;
    return buf;
#endif
}

static int fir_vk3d_alloc_tex_slot(void) {
    for (int i = 1; i <= FIR_VK3D_MAX_TEXTURES; i++) {
        if (!g_fir_vk3d.textures[i].used) return i;
    }
    return 0;
}

int64_t fir_vk3d_tex_checker(int64_t size_arg, int64_t rgb1, int64_t rgb2) {
    if (!g_fir_vk3d.initialized) return 0;
    int64_t sz = size_arg;
    if (sz < 16) sz = 16;
    if (sz > 512) sz = 512;
    uint32_t s = (uint32_t)sz;
    int slot_idx = fir_vk3d_alloc_tex_slot();
    if (slot_idx <= 0) return 0;

    uint8_t *rgba = (uint8_t *)malloc((size_t)s * (size_t)s * 4U);
    if (!rgba) return 0;
    uint32_t c1 = (uint32_t)((uint64_t)rgb1 & 0xFFFFFFU);
    uint32_t c2 = (uint32_t)((uint64_t)rgb2 & 0xFFFFFFU);
    uint8_t r1 = (uint8_t)((c1 >> 16) & 0xFFU), g1 = (uint8_t)((c1 >> 8) & 0xFFU), b1 = (uint8_t)(c1 & 0xFFU);
    uint8_t r2 = (uint8_t)((c2 >> 16) & 0xFFU), g2 = (uint8_t)((c2 >> 8) & 0xFFU), b2 = (uint8_t)(c2 & 0xFFU);
    uint32_t tile = s / 8U;
    if (tile < 1U) tile = 1U;
    for (uint32_t y = 0; y < s; y++) {
        for (uint32_t x = 0; x < s; x++) {
            int odd = (((x / tile) + (y / tile)) & 1U) != 0U;
            size_t o = ((size_t)y * (size_t)s + (size_t)x) * 4U;
            rgba[o + 0] = odd ? r2 : r1;
            rgba[o + 1] = odd ? g2 : g1;
            rgba[o + 2] = odd ? b2 : b1;
            rgba[o + 3] = 255U;
        }
    }
    int ok = fir_vk3d_upload_rgba_texture(s, s, rgba, &g_fir_vk3d.textures[slot_idx]);
    free(rgba);
    return ok ? (int64_t)slot_idx : 0;
}

static uint16_t fir_vk3d_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t fir_vk3d_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int fir_vk3d_ppm_next_u32(const uint8_t *buf, size_t len, size_t *pos, uint32_t *out) {
    size_t i = *pos;
    while (i < len) {
        if (buf[i] == '#') {
            while (i < len && buf[i] != '\n') i++;
        } else if (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n') {
            i++;
        } else {
            break;
        }
    }
    if (i >= len || buf[i] < '0' || buf[i] > '9') return 0;
    uint64_t v = 0;
    while (i < len && buf[i] >= '0' && buf[i] <= '9') {
        v = v * 10ULL + (uint64_t)(buf[i] - '0');
        if (v > 0xFFFFFFFFULL) return 0;
        i++;
    }
    *pos = i;
    *out = (uint32_t)v;
    return 1;
}

#ifndef _WIN32
typedef struct FirPngImage {
    void    *opaque;
    uint32_t version;
    uint32_t width;
    uint32_t height;
    uint32_t format;
    uint32_t flags;
    uint32_t colormap_entries;
    uint32_t warning_or_error;
    char     message[64];
} FirPngImage;

static uint8_t *fir_vk3d_decode_png_rgba(
    const char *path, const uint8_t *buf, size_t len, uint32_t *out_w, uint32_t *out_h
) {
    (void)path; /* Always decode from O_NOFOLLOW-verified memory buffer */
    void *lib = dlopen("libpng16.so.16", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libpng.so", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) return NULL;

    int (*fn_begin_mem)(FirPngImage *, const void *, size_t) = NULL;
    int (*fn_finish)(FirPngImage *, const void *, void *, int32_t, void *) = NULL;
    void (*fn_free)(FirPngImage *) = NULL;

    void *s_mem  = dlsym(lib, "png_image_begin_read_from_memory");
    void *s_fin  = dlsym(lib, "png_image_finish_read");
    void *s_free = dlsym(lib, "png_image_free");
    if (s_mem)  memcpy(&fn_begin_mem,  &s_mem,  sizeof(fn_begin_mem));
    if (s_fin)  memcpy(&fn_finish,     &s_fin,  sizeof(fn_finish));
    if (s_free) memcpy(&fn_free,       &s_free, sizeof(fn_free));

    if (!fn_finish || !fn_begin_mem) {
        dlclose(lib);
        return NULL;
    }

    FirPngImage img;
    memset(&img, 0, sizeof(img));
    img.version = 1U; /* PNG_IMAGE_VERSION */

    int ok = fn_begin_mem(&img, buf, len);
    if (!ok || img.width == 0U || img.height == 0U || img.width > 2048U || img.height > 2048U) {
        if (fn_free) fn_free(&img);
        dlclose(lib);
        return NULL;
    }

    uint64_t rgba_sz = (uint64_t)img.width * (uint64_t)img.height * 4ULL;
    if (rgba_sz == 0ULL || rgba_sz > 64ULL * 1024ULL * 1024ULL || rgba_sz > (uint64_t)SIZE_MAX) {
        if (fn_free) fn_free(&img);
        dlclose(lib);
        return NULL;
    }

    img.format = 3U; /* PNG_FORMAT_RGBA */
    uint8_t *rgba = (uint8_t *)malloc((size_t)rgba_sz);
    if (!rgba) {
        if (fn_free) fn_free(&img);
        dlclose(lib);
        return NULL;
    }

    if (!fn_finish(&img, NULL, rgba, 0, NULL)) {
        free(rgba);
        if (fn_free) fn_free(&img);
        dlclose(lib);
        return NULL;
    }

    *out_w = img.width;
    *out_h = img.height;
    if (fn_free) fn_free(&img);
    dlclose(lib);
    return rgba;
}

#if defined(__LP64__) && (defined(__x86_64__) || defined(__aarch64__))
typedef struct FirJpegErrMgr {
    void   (*error_exit)(void *cinfo);
    uint8_t  pad[256];
    jmp_buf  jb;
} FirJpegErrMgr;

static void fir_vk3d_jpeg_error_exit(void *cinfo) {
    void *err_ptr = NULL;
    memcpy(&err_ptr, cinfo, sizeof(err_ptr));
    FirJpegErrMgr *mgr = (FirJpegErrMgr *)err_ptr;
    longjmp(mgr->jb, 1);
}

typedef struct FirJpegAbi {
    int    ver;
    size_t cinfo_sz;
    size_t off_ocs;
    size_t off_w;
    size_t off_h;
    size_t off_comp;
    size_t off_scan;
} FirJpegAbi;

typedef struct FirJpegDecCtx {
    const FirJpegAbi *abi;
    uint8_t *volatile rgba;
    uint8_t *volatile rowbuf;
    volatile int      created;
} FirJpegDecCtx;

static uint8_t *fir_vk3d_decode_jpeg_rgba(
    const uint8_t *buf, size_t len, uint32_t *out_w, uint32_t *out_h
) {
    static const FirJpegAbi abi80 = { 80, 656U, 64U, 136U, 140U, 148U, 168U };
    static const FirJpegAbi abi62 = { 62, 624U, 56U, 128U, 132U, 140U, 160U };

    FirJpegDecCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.abi = &abi80;

    void *lib = dlopen("libjpeg.so.8", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) {
        lib = dlopen("libjpeg.so.62", RTLD_LAZY | RTLD_LOCAL);
        ctx.abi = &abi62;
    }
    if (!lib) return NULL;

    void *(*fn_std_err)(void *) = NULL;
    void  (*fn_create)(void *, int, size_t) = NULL;
    void  (*fn_mem_src)(void *, const unsigned char *, unsigned long) = NULL;
    int   (*fn_read_hdr)(void *, int) = NULL;
    int   (*fn_start)(void *) = NULL;
    unsigned int (*fn_read_scan)(void *, unsigned char **, unsigned int) = NULL;
    int   (*fn_finish)(void *) = NULL;
    void  (*fn_destroy)(void *) = NULL;

    void *s_err = dlsym(lib, "jpeg_std_error");
    void *s_cre = dlsym(lib, "jpeg_CreateDecompress");
    void *s_mem = dlsym(lib, "jpeg_mem_src");
    void *s_hdr = dlsym(lib, "jpeg_read_header");
    void *s_sta = dlsym(lib, "jpeg_start_decompress");
    void *s_scn = dlsym(lib, "jpeg_read_scanlines");
    void *s_fin = dlsym(lib, "jpeg_finish_decompress");
    void *s_dst = dlsym(lib, "jpeg_destroy_decompress");
    if (s_err) memcpy(&fn_std_err,   &s_err, sizeof(fn_std_err));
    if (s_cre) memcpy(&fn_create,    &s_cre, sizeof(fn_create));
    if (s_mem) memcpy(&fn_mem_src,   &s_mem, sizeof(fn_mem_src));
    if (s_hdr) memcpy(&fn_read_hdr,  &s_hdr, sizeof(fn_read_hdr));
    if (s_sta) memcpy(&fn_start,     &s_sta, sizeof(fn_start));
    if (s_scn) memcpy(&fn_read_scan, &s_scn, sizeof(fn_read_scan));
    if (s_fin) memcpy(&fn_finish,    &s_fin, sizeof(fn_finish));
    if (s_dst) memcpy(&fn_destroy,   &s_dst, sizeof(fn_destroy));

    if (!fn_std_err || !fn_create || !fn_mem_src || !fn_read_hdr ||
        !fn_start || !fn_read_scan || !fn_finish || !fn_destroy) {
        dlclose(lib);
        return NULL;
    }

    uint8_t cinfo[1024];
    memset(cinfo, 0, sizeof(cinfo));
    FirJpegErrMgr jerr;
    memset(&jerr, 0, sizeof(jerr));
    void *err_ret = fn_std_err(&jerr);
    jerr.error_exit = fir_vk3d_jpeg_error_exit;
    memcpy(cinfo, &err_ret, sizeof(err_ret));

    if (setjmp(jerr.jb) != 0) {
        if (ctx.created) fn_destroy(cinfo);
        free(ctx.rowbuf);
        free(ctx.rgba);
        dlclose(lib);
        return NULL;
    }

    fn_create(cinfo, ctx.abi->ver, ctx.abi->cinfo_sz);
    ctx.created = 1;
    fn_mem_src(cinfo, buf, (unsigned long)len);
    if (fn_read_hdr(cinfo, 1) != 1) {
        fn_destroy(cinfo);
        dlclose(lib);
        return NULL;
    }
    {
        int ocs_rgb = 2; /* JCS_RGB */
        memcpy(cinfo + ctx.abi->off_ocs, &ocs_rgb, sizeof(ocs_rgb));
    }
    if (!fn_start(cinfo)) {
        fn_destroy(cinfo);
        dlclose(lib);
        return NULL;
    }

    uint32_t w = 0, h = 0;
    int comps = 0;
    memcpy(&w, cinfo + ctx.abi->off_w, sizeof(w));
    memcpy(&h, cinfo + ctx.abi->off_h, sizeof(h));
    memcpy(&comps, cinfo + ctx.abi->off_comp, sizeof(comps));
    if (w == 0U || h == 0U || w > 2048U || h > 2048U || comps != 3) {
        fn_destroy(cinfo);
        dlclose(lib);
        return NULL;
    }

    uint64_t rgba_sz = (uint64_t)w * (uint64_t)h * 4ULL;
    uint64_t row_sz  = (uint64_t)w * 3ULL;
    if (rgba_sz == 0ULL || rgba_sz > 64ULL * 1024ULL * 1024ULL ||
        rgba_sz > (uint64_t)SIZE_MAX || row_sz > (uint64_t)SIZE_MAX) {
        fn_destroy(cinfo);
        dlclose(lib);
        return NULL;
    }

    ctx.rgba = (uint8_t *)malloc((size_t)rgba_sz);
    ctx.rowbuf = (uint8_t *)malloc((size_t)row_sz);
    if (!ctx.rgba || !ctx.rowbuf) {
        fn_destroy(cinfo);
        free(ctx.rowbuf);
        free(ctx.rgba);
        dlclose(lib);
        return NULL;
    }

    int incomplete = 0;
    for (uint32_t y = 0; y < h; y++) {
        uint32_t scanline = 0;
        memcpy(&scanline, cinfo + ctx.abi->off_scan, sizeof(scanline));
        if (scanline >= h) { incomplete = 1; break; }
        unsigned char *rowptr = ctx.rowbuf;
        if (fn_read_scan(cinfo, &rowptr, 1U) != 1U) { incomplete = 1; break; }
        uint8_t *dst_row = ctx.rgba + (size_t)y * (size_t)w * 4U;
        for (uint32_t x = 0; x < w; x++) {
            dst_row[x * 4U + 0U] = ctx.rowbuf[x * 3U + 0U];
            dst_row[x * 4U + 1U] = ctx.rowbuf[x * 3U + 1U];
            dst_row[x * 4U + 2U] = ctx.rowbuf[x * 3U + 2U];
            dst_row[x * 4U + 3U] = 255U;
        }
    }

    if (incomplete) {
        fn_destroy(cinfo);
        free(ctx.rowbuf);
        free(ctx.rgba);
        dlclose(lib);
        return NULL;
    }

    fn_finish(cinfo);
    fn_destroy(cinfo);
    free(ctx.rowbuf);
    dlclose(lib);
    *out_w = w;
    *out_h = h;
    return ctx.rgba;
}
#else
static uint8_t *fir_vk3d_decode_jpeg_rgba(
    const uint8_t *buf, size_t len, uint32_t *out_w, uint32_t *out_h
) {
    (void)buf;
    (void)len;
    (void)out_w;
    (void)out_h;
    return NULL;
}
#endif
#endif

static uint8_t *fir_vk3d_decode_image_rgba(
    const char *path, const uint8_t *buf, size_t len, uint32_t *out_w, uint32_t *out_h
) {
    if (!buf || len < 12U || !out_w || !out_h) return NULL;

#ifndef _WIN32
    /* 0a. PNG via dynamic libpng16 (zero static link) */
    if (buf[0] == 0x89U && buf[1] == 'P' && buf[2] == 'N' && buf[3] == 'G' &&
        buf[4] == 0x0DU && buf[5] == 0x0AU && buf[6] == 0x1AU && buf[7] == 0x0AU) {
        return fir_vk3d_decode_png_rgba(path, buf, len, out_w, out_h);
    }

    /* 0b. JPEG via dynamic libjpeg (optional, zero static link) */
    if (buf[0] == 0xFFU && buf[1] == 0xD8U && buf[2] == 0xFFU) {
        return fir_vk3d_decode_jpeg_rgba(buf, len, out_w, out_h);
    }
#else
    (void)path;
#endif

    /* 1. PPM P6 */
    if (buf[0] == 'P' && buf[1] == '6' &&
        (buf[2] == ' ' || buf[2] == '\t' || buf[2] == '\r' || buf[2] == '\n' || buf[2] == '#')) {
        size_t pos = 2;
        uint32_t w = 0, h = 0, maxv = 0;
        if (!fir_vk3d_ppm_next_u32(buf, len, &pos, &w) ||
            !fir_vk3d_ppm_next_u32(buf, len, &pos, &h) ||
            !fir_vk3d_ppm_next_u32(buf, len, &pos, &maxv)) {
            return NULL;
        }
        if (w == 0U || h == 0U || w > 2048U || h > 2048U || maxv != 255U) return NULL;
        if (pos >= len) return NULL;
        pos++; /* single whitespace byte after maxval */
        uint64_t need = (uint64_t)w * (uint64_t)h * 3ULL;
        uint64_t rgba_sz = (uint64_t)w * (uint64_t)h * 4ULL;
        if (need > (uint64_t)(len - pos) || rgba_sz == 0ULL || rgba_sz > (uint64_t)SIZE_MAX) return NULL;
        uint8_t *rgba = (uint8_t *)malloc((size_t)rgba_sz);
        if (!rgba) return NULL;
        size_t npix = (size_t)w * (size_t)h;
        for (size_t i = 0; i < npix; i++) {
            rgba[i * 4 + 0] = buf[pos + i * 3 + 0];
            rgba[i * 4 + 1] = buf[pos + i * 3 + 1];
            rgba[i * 4 + 2] = buf[pos + i * 3 + 2];
            rgba[i * 4 + 3] = 255U;
        }
        *out_w = w;
        *out_h = h;
        return rgba;
    }

    /* 2. Uncompressed 24/32-bit BMP */
    if (len >= 54U && buf[0] == 'B' && buf[1] == 'M') {
        uint32_t px_off = fir_vk3d_le32(buf + 10);
        uint32_t dib_sz = fir_vk3d_le32(buf + 14);
        int32_t  bw     = (int32_t)fir_vk3d_le32(buf + 18);
        int32_t  bh     = (int32_t)fir_vk3d_le32(buf + 22);
        uint16_t planes = fir_vk3d_le16(buf + 26);
        uint16_t bpp    = fir_vk3d_le16(buf + 28);
        uint32_t comp   = fir_vk3d_le32(buf + 30);
        if (dib_sz < 40U || planes != 1U || (bpp != 24U && bpp != 32U) || comp != 0U) return NULL;
        int top_down = (bh < 0);
        int64_t ah = top_down ? -(int64_t)bh : (int64_t)bh;
        if (bw <= 0 || bw > 2048 || ah <= 0 || ah > 2048) return NULL;
        uint32_t w = (uint32_t)bw;
        uint32_t h = (uint32_t)ah;
        uint32_t bpp_bytes = bpp / 8U;
        uint64_t stride = (((uint64_t)w * bpp_bytes) + 3ULL) & ~3ULL;
        uint64_t img_bytes = stride * (uint64_t)h;
        uint64_t rgba_sz = (uint64_t)w * (uint64_t)h * 4ULL;
        if ((uint64_t)px_off > (uint64_t)len ||
            img_bytes > (uint64_t)len - (uint64_t)px_off ||
            rgba_sz == 0ULL || rgba_sz > (uint64_t)SIZE_MAX) {
            return NULL;
        }
        uint8_t *rgba = (uint8_t *)malloc((size_t)rgba_sz);
        if (!rgba) return NULL;
        for (uint32_t y = 0; y < h; y++) {
            uint32_t src_y = top_down ? y : (h - 1U - y);
            const uint8_t *row = buf + px_off + (size_t)src_y * (size_t)stride;
            for (uint32_t x = 0; x < w; x++) {
                size_t d = ((size_t)y * (size_t)w + (size_t)x) * 4U;
                size_t s = (size_t)x * (size_t)bpp_bytes;
                rgba[d + 0] = row[s + 2];
                rgba[d + 1] = row[s + 1];
                rgba[d + 2] = row[s + 0];
                rgba[d + 3] = (bpp == 32U) ? row[s + 3] : 255U;
            }
        }
        *out_w = w;
        *out_h = h;
        return rgba;
    }

    /* 3. Uncompressed 24/32-bit True-Color TGA */
    if (len >= 18U) {
        uint8_t  id_len    = buf[0];
        uint8_t  cmap_type = buf[1];
        uint8_t  img_type  = buf[2];
        uint32_t w         = (uint32_t)fir_vk3d_le16(buf + 12);
        uint32_t h         = (uint32_t)fir_vk3d_le16(buf + 14);
        uint8_t  bpp       = buf[16];
        uint8_t  desc      = buf[17];
        if (cmap_type != 0U || img_type != 2U || (bpp != 24U && bpp != 32U)) return NULL;
        if (w == 0U || h == 0U || w > 2048U || h > 2048U) return NULL;
        size_t off = 18U + (size_t)id_len;
        if (off > len) return NULL;
        uint32_t bpp_bytes = (uint32_t)(bpp / 8U);
        uint64_t need = (uint64_t)w * (uint64_t)h * (uint64_t)bpp_bytes;
        uint64_t rgba_sz = (uint64_t)w * (uint64_t)h * 4ULL;
        if (need > (uint64_t)(len - off) || rgba_sz == 0ULL || rgba_sz > (uint64_t)SIZE_MAX) return NULL;
        int top_origin = (desc & 0x20U) != 0U;
        uint8_t *rgba = (uint8_t *)malloc((size_t)rgba_sz);
        if (!rgba) return NULL;
        for (uint32_t y = 0; y < h; y++) {
            uint32_t src_y = top_origin ? y : (h - 1U - y);
            const uint8_t *row = buf + off + (size_t)src_y * (size_t)w * (size_t)bpp_bytes;
            for (uint32_t x = 0; x < w; x++) {
                size_t d = ((size_t)y * (size_t)w + (size_t)x) * 4U;
                size_t s = (size_t)x * (size_t)bpp_bytes;
                rgba[d + 0] = row[s + 2];
                rgba[d + 1] = row[s + 1];
                rgba[d + 2] = row[s + 0];
                rgba[d + 3] = (bpp == 32U) ? row[s + 3] : 255U;
            }
        }
        *out_w = w;
        *out_h = h;
        return rgba;
    }
    return NULL;
}

int64_t fir_vk3d_tex_load(const char *path) {
    if (!g_fir_vk3d.initialized) return 0;
    int slot_idx = fir_vk3d_alloc_tex_slot();
    if (slot_idx <= 0) return 0;

    size_t flen = 0;
    uint8_t *fbuf = fir_vk3d_read_safe_file(path, 32U * 1024U * 1024U, &flen);
    if (!fbuf) return 0;

    uint32_t w = 0, h = 0;
    uint8_t *rgba = fir_vk3d_decode_image_rgba(path, fbuf, flen, &w, &h);
    free(fbuf);
    if (!rgba) return 0;

    int ok = fir_vk3d_upload_rgba_texture(w, h, rgba, &g_fir_vk3d.textures[slot_idx]);
    free(rgba);
    return ok ? (int64_t)slot_idx : 0;
}

int64_t fir_vk3d_tex_bind(int64_t handle) {
    if (!g_fir_vk3d.initialized) return 0;
    if (handle == 0) {
        g_fir_vk3d.cur_tex = 0;
        return 1;
    }
    if (handle >= 1 && handle <= FIR_VK3D_MAX_TEXTURES && g_fir_vk3d.textures[handle].used) {
        g_fir_vk3d.cur_tex = (int32_t)handle;
        return 1;
    }
    return 0;
}

int64_t fir_vk3d_tex_free(int64_t handle) {
    if (!g_fir_vk3d.initialized) return 0;
    if (handle < 1 || handle > FIR_VK3D_MAX_TEXTURES || !g_fir_vk3d.textures[handle].used) return 0;
    if (g_fir_vk3d.device && g_fir_vk3d.vkDeviceWaitIdle) {
        g_fir_vk3d.vkDeviceWaitIdle(g_fir_vk3d.device);
    }
    fir_vk3d_free_tex_slot(&g_fir_vk3d.textures[handle]);
    if (g_fir_vk3d.cur_tex == (int32_t)handle) {
        g_fir_vk3d.cur_tex = 0;
    }
    return 1;
}

/* Wavefront .obj 3D Mesh Loader (caps at 200,000 triangles) */
#define FIR_VK3D_MAX_OBJ_TRIS 200000U

static int fir_vk3d_obj_resolve_idx(int raw, size_t count) {
    if (raw > 0) {
        if ((size_t)raw <= count) return raw - 1;
        return -1;
    }
    if (raw < 0) {
        int64_t r = (int64_t)count + (int64_t)raw;
        if (r >= 0 && (size_t)r < count) return (int)r;
        return -1;
    }
    return -1;
}

static int fir_vk3d_obj_parse_int(const char *s, char **out_end) {
    long v = strtol(s, out_end, 10);
    if (v < -10000000L || v > 10000000L) return 0;
    return (int)v;
}

static void fir_vk3d_obj_parse_fvert(const char *tok, int *out_v, int *out_vt, int *out_vn) {
    *out_v = 0;
    *out_vt = 0;
    *out_vn = 0;
    char *end = NULL;
    *out_v = fir_vk3d_obj_parse_int(tok, &end);
    if (!end || *end != '/') return;
    const char *p = end + 1;
    if (*p != '/' && *p != '\0') {
        *out_vt = fir_vk3d_obj_parse_int(p, &end);
        p = end ? end : p;
    }
    if (*p == '/') {
        p++;
        if (*p != '\0') {
            *out_vn = fir_vk3d_obj_parse_int(p, &end);
        }
    }
}

int64_t fir_vk3d_mesh_load(const char *path) {
    int slot_idx = 0;
    for (int i = 1; i <= FIR_VK3D_MAX_MESHES; i++) {
        if (!g_fir_vk3d_meshes[i].used) { slot_idx = i; break; }
    }
    if (slot_idx <= 0) return 0;

    size_t flen = 0;
    uint8_t *fbuf = fir_vk3d_read_safe_file(path, 32U * 1024U * 1024U, &flen);
    if (!fbuf) return 0;

    float *vp = NULL, *vt = NULL, *vn = NULL;
    size_t vp_cnt = 0, vp_cap = 0;
    size_t vt_cnt = 0, vt_cap = 0;
    size_t vn_cnt = 0, vn_cap = 0;
    FirVk3dMeshTri *tris = NULL;
    size_t tri_cnt = 0, tri_cap = 0;
    int oom = 0;

    char *p = (char *)fbuf;
    char *end_all = p + flen;
    while (p < end_all && !oom) {
        char *line = p;
        char *nl = (char *)memchr(p, '\n', (size_t)(end_all - p));
        if (nl) {
            *nl = '\0';
            p = nl + 1;
        } else {
            p = end_all;
        }
        while (*line == ' ' || *line == '\t') line++;
        if (*line == '\0' || *line == '#' || *line == '\r') continue;

        if (line[0] == 'v' && (line[1] == ' ' || line[1] == '\t')) {
            float x = 0.0f, y = 0.0f, z = 0.0f;
            if (sscanf(line + 2, "%f %f %f", &x, &y, &z) == 3) {
                if (vp_cnt >= 1000000U) { oom = 1; break; }
                if (vp_cnt >= vp_cap) {
                    size_t nc = vp_cap ? vp_cap * 2U : 256U;
                    if (nc > 1000000U) nc = 1000000U;
                    if (nc > SIZE_MAX / (3U * sizeof(float))) { oom = 1; break; }
                    float *nb = (float *)realloc(vp, nc * 3U * sizeof(float));
                    if (!nb) { oom = 1; break; }
                    vp = nb; vp_cap = nc;
                }
                vp[vp_cnt * 3 + 0] = x;
                vp[vp_cnt * 3 + 1] = y;
                vp[vp_cnt * 3 + 2] = z;
                vp_cnt++;
            }
        } else if (line[0] == 'v' && line[1] == 't' && (line[2] == ' ' || line[2] == '\t')) {
            float u = 0.0f, v = 0.0f;
            if (sscanf(line + 3, "%f %f", &u, &v) >= 2) {
                if (vt_cnt >= 1000000U) { oom = 1; break; }
                if (vt_cnt >= vt_cap) {
                    size_t nc = vt_cap ? vt_cap * 2U : 256U;
                    if (nc > 1000000U) nc = 1000000U;
                    if (nc > SIZE_MAX / (2U * sizeof(float))) { oom = 1; break; }
                    float *nb = (float *)realloc(vt, nc * 2U * sizeof(float));
                    if (!nb) { oom = 1; break; }
                    vt = nb; vt_cap = nc;
                }
                vt[vt_cnt * 2 + 0] = u;
                vt[vt_cnt * 2 + 1] = 1.0f - v;
                vt_cnt++;
            }
        } else if (line[0] == 'v' && line[1] == 'n' && (line[2] == ' ' || line[2] == '\t')) {
            float nx = 0.0f, ny = 0.0f, nz = 0.0f;
            if (sscanf(line + 3, "%f %f %f", &nx, &ny, &nz) == 3) {
                if (vn_cnt >= 1000000U) { oom = 1; break; }
                if (vn_cnt >= vn_cap) {
                    size_t nc = vn_cap ? vn_cap * 2U : 256U;
                    if (nc > 1000000U) nc = 1000000U;
                    if (nc > SIZE_MAX / (3U * sizeof(float))) { oom = 1; break; }
                    float *nb = (float *)realloc(vn, nc * 3U * sizeof(float));
                    if (!nb) { oom = 1; break; }
                    vn = nb; vn_cap = nc;
                }
                vn[vn_cnt * 3 + 0] = nx;
                vn[vn_cnt * 3 + 1] = ny;
                vn[vn_cnt * 3 + 2] = nz;
                vn_cnt++;
            }
        } else if (line[0] == 'f' && (line[1] == ' ' || line[1] == '\t')) {
            int fvi[64], fvti[64], fvni[64];
            int fn = 0;
            char *q = line + 2;
            while (*q && fn < 64) {
                while (*q == ' ' || *q == '\t' || *q == '\r') q++;
                if (*q == '\0' || *q == '#') break;
                char *tok = q;
                while (*q && *q != ' ' && *q != '\t' && *q != '\r' && *q != '#') q++;
                char saved = *q;
                *q = '\0';
                int rv = 0, rvt = 0, rvn = 0;
                fir_vk3d_obj_parse_fvert(tok, &rv, &rvt, &rvn);
                *q = saved;
                int iv = fir_vk3d_obj_resolve_idx(rv, vp_cnt);
                if (iv >= 0) {
                    fvi[fn]  = iv;
                    fvti[fn] = fir_vk3d_obj_resolve_idx(rvt, vt_cnt);
                    fvni[fn] = fir_vk3d_obj_resolve_idx(rvn, vn_cnt);
                    fn++;
                }
            }
            for (int k = 1; k + 1 < fn; k++) {
                if (tri_cnt >= FIR_VK3D_MAX_OBJ_TRIS) break;
                if (tri_cnt >= tri_cap) {
                    size_t nc = tri_cap ? tri_cap * 2U : 256U;
                    if (nc > FIR_VK3D_MAX_OBJ_TRIS) nc = FIR_VK3D_MAX_OBJ_TRIS;
                    FirVk3dMeshTri *nb = (FirVk3dMeshTri *)realloc(tris, nc * sizeof(FirVk3dMeshTri));
                    if (!nb) { oom = 1; break; }
                    tris = nb; tri_cap = nc;
                }
                int idxs[3] = { 0, k, k + 1 };
                FirVk3dMeshTri *t = &tris[tri_cnt];
                int has_all_n = 1;
                for (int c = 0; c < 3; c++) {
                    int iv = fvi[idxs[c]];
                    int ivt = fvti[idxs[c]];
                    int ivn = fvni[idxs[c]];
                    t->p[c][0] = vp[iv * 3 + 0];
                    t->p[c][1] = vp[iv * 3 + 1];
                    t->p[c][2] = vp[iv * 3 + 2];
                    if (ivt >= 0) {
                        t->uv[c][0] = vt[ivt * 2 + 0];
                        t->uv[c][1] = vt[ivt * 2 + 1];
                    } else {
                        t->uv[c][0] = (c == 1) ? 1.0f : (c == 2 ? 0.5f : 0.0f);
                        t->uv[c][1] = (c == 2) ? 0.0f : 1.0f;
                    }
                    if (ivn >= 0) {
                        t->n[c][0] = vn[ivn * 3 + 0];
                        t->n[c][1] = vn[ivn * 3 + 1];
                        t->n[c][2] = vn[ivn * 3 + 2];
                    } else {
                        has_all_n = 0;
                    }
                }
                if (!has_all_n) {
                    float e1x = t->p[1][0] - t->p[0][0];
                    float e1y = t->p[1][1] - t->p[0][1];
                    float e1z = t->p[1][2] - t->p[0][2];
                    float e2x = t->p[2][0] - t->p[0][0];
                    float e2y = t->p[2][1] - t->p[0][1];
                    float e2z = t->p[2][2] - t->p[0][2];
                    float fnx = e1y * e2z - e1z * e2y;
                    float fny = e1z * e2x - e1x * e2z;
                    float fnz = e1x * e2y - e1y * e2x;
                    float fl = sqrtf(fnx * fnx + fny * fny + fnz * fnz);
                    if (fl > 1e-7f) {
                        fnx /= fl; fny /= fl; fnz /= fl;
                    } else {
                        fnx = 0.0f; fny = 1.0f; fnz = 0.0f;
                    }
                    for (int c = 0; c < 3; c++) {
                        t->n[c][0] = fnx;
                        t->n[c][1] = fny;
                        t->n[c][2] = fnz;
                    }
                }
                tri_cnt++;
            }
        }
    }

    free(fbuf);
    free(vp);
    free(vt);
    free(vn);
    if (oom || tri_cnt == 0U) {
        free(tris);
        return 0;
    }

    g_fir_vk3d_meshes[slot_idx].used = 1;
    g_fir_vk3d_meshes[slot_idx].tri_count = (uint32_t)tri_cnt;
    g_fir_vk3d_meshes[slot_idx].tris = tris;
    return (int64_t)slot_idx;
}

int64_t fir_vk3d_mesh_draw(
    int64_t handle,
    int64_t x, int64_t y, int64_t z,
    int64_t rx, int64_t ry, int64_t rz,
    int64_t scale, int64_t rgb
) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0;
    if (handle < 1 || handle > FIR_VK3D_MAX_MESHES || !g_fir_vk3d_meshes[handle].used) return 0;
    const FirVk3dMeshSlot *m = &g_fir_vk3d_meshes[handle];
    float sc = (float)((double)scale * 0.001);
    if (sc <= 0.0f) return 0;

    float tx = (float)((double)x * 0.001);
    float ty = (float)((double)y * 0.001);
    float tz = (float)((double)z * 0.001);

    const double deg2rad = 3.14159265358979323846 / 180.0;
    float arx = (float)((double)rx * deg2rad);
    float ary = (float)((double)ry * deg2rad);
    float arz = (float)((double)rz * deg2rad);
    float cx = cosf(arx), sx = sinf(arx);
    float cy = cosf(ary), sy = sinf(ary);
    float cz = cosf(arz), sz = sinf(arz);

    /* R = Rz * Ry * Rx */
    float r00 = cz * cy;
    float r01 = cz * sy * sx - sz * cx;
    float r02 = cz * sy * cx + sz * sx;
    float r10 = sz * cy;
    float r11 = sz * sy * sx + cz * cx;
    float r12 = sz * sy * cx - cz * sx;
    float r20 = -sy;
    float r21 = cy * sx;
    float r22 = cy * cx;

    uint32_t col = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float br = (float)((col >> 16) & 0xFFU) * inv255;
    float bg = (float)((col >> 8)  & 0xFFU) * inv255;
    float bb = (float)(col & 0xFFU) * inv255;

    uint32_t start_vc = g_fir_vk3d.vert_count;
    uint32_t vc = start_vc;
    float *dst = g_fir_vk3d.vb_ptr + (size_t)vc * FIR_VK3D_VERT_FLOATS;

    for (uint32_t ti = 0; ti < m->tri_count; ti++) {
        if (vc + 3U > FIR_VK3D_3D_MAX_VERTS) break;
        const FirVk3dMeshTri *t = &m->tris[ti];
        for (int c = 0; c < 3; c++) {
            float lx = t->p[c][0] * sc;
            float ly = t->p[c][1] * sc;
            float lz = t->p[c][2] * sc;
            float wx = r00 * lx + r01 * ly + r02 * lz + tx;
            float wy = r10 * lx + r11 * ly + r12 * lz + ty;
            float wz = r20 * lx + r21 * ly + r22 * lz + tz;

            float nx = r00 * t->n[c][0] + r01 * t->n[c][1] + r02 * t->n[c][2];
            float ny = r10 * t->n[c][0] + r11 * t->n[c][1] + r12 * t->n[c][2];
            float nz = r20 * t->n[c][0] + r21 * t->n[c][1] + r22 * t->n[c][2];
            float nl = sqrtf(nx * nx + ny * ny + nz * nz);
            if (nl > 1e-7f) { nx /= nl; ny /= nl; nz /= nl; }
            else { nx = 0.0f; ny = 1.0f; nz = 0.0f; }

            float cr, cg, cb;
            fir_vk3d_shade_vertex(wx, wy, wz, nx, ny, nz, br, bg, bb, &cr, &cg, &cb);
            FIR_VK3D_WRITE_VERT(dst, wx, wy, wz, cr, cg, cb, t->uv[c][0], t->uv[c][1], nx, ny, nz);
        }
        vc += 3U;
    }

    fir_vk3d_finalize_3d_tris(start_vc, vc - start_vc);
    return 1;
}

int64_t fir_vk3d_mesh_free(int64_t handle) {
    if (handle < 1 || handle > FIR_VK3D_MAX_MESHES || !g_fir_vk3d_meshes[handle].used) return 0;
    free(g_fir_vk3d_meshes[handle].tris);
    memset(&g_fir_vk3d_meshes[handle], 0, sizeof(g_fir_vk3d_meshes[handle]));
    return 1;
}

/* =========================================================================
 * Vulkan 3D Engine v1.6.0 Upgrades:
 *  - Atmospheric linear depth fog (fir_vk3d_fog)
 *  - Blinn-Phong specular & material alpha (fir_vk3d_material)
 *  - Procedural 3D primitives (sphere, plane, cylinder, line)
 *  - 2D HUD bitmap text & textured sprites (hud_text, hud_sprite)
 * ========================================================================= */

int64_t fir_vk3d_fog(int64_t enabled, int64_t start_milli, int64_t end_milli, int64_t rgb) {
    g_fir_vk3d_fog_enabled = (enabled != 0) ? 1 : 0;
    float s = (float)((double)start_milli * 0.001);
    float e = (float)((double)end_milli * 0.001);
    if (s < 0.0f) s = 0.0f;
    if (e < s) e = s;
    g_fir_vk3d_fog_start = s;
    g_fir_vk3d_fog_end   = e;
    uint32_t c = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    g_fir_vk3d_fog_r = (float)((c >> 16) & 0xFFU) * inv255;
    g_fir_vk3d_fog_g = (float)((c >> 8)  & 0xFFU) * inv255;
    g_fir_vk3d_fog_b = (float)(c & 0xFFU) * inv255;
    return 1;
}

int64_t fir_vk3d_material(int64_t shininess, int64_t spec_strength_milli, int64_t alpha_milli) {
    if (shininess < 1) shininess = 1;
    if (shininess > 256) shininess = 256;
    if (spec_strength_milli < 0) spec_strength_milli = 0;
    if (spec_strength_milli > 2000) spec_strength_milli = 2000;
    if (alpha_milli < 0) alpha_milli = 0;
    if (alpha_milli > 1000) alpha_milli = 1000;
    g_fir_vk3d_mat_shininess = (float)shininess;
    g_fir_vk3d_mat_spec      = (float)((double)spec_strength_milli * 0.001);
    g_fir_vk3d_mat_alpha     = (float)((double)alpha_milli * 0.001);
    return 1;
}

int64_t fir_vk3d_sphere(
    int64_t x, int64_t y, int64_t z,
    int64_t radius_milli, int64_t segments, int64_t rgb
) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0;
    float r = (float)((double)radius_milli * 0.001);
    if (r <= 0.0f) return 0;
    int segs = (int)segments;
    if (segs < 6) segs = 6;
    if (segs > 32) segs = 32;
    int stacks = segs / 2;
    if (stacks < 4) stacks = 4;
    int slices = segs;

    uint32_t need_verts = (uint32_t)(stacks * slices * 6);
    uint32_t start_vc = g_fir_vk3d.vert_count;
    if (start_vc + need_verts > FIR_VK3D_3D_MAX_VERTS) return 0;

    float cx = (float)((double)x * 0.001);
    float cy = (float)((double)y * 0.001);
    float cz = (float)((double)z * 0.001);

    uint32_t col = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float br = (float)((col >> 16) & 0xFFU) * inv255;
    float bg = (float)((col >> 8)  & 0xFFU) * inv255;
    float bb = (float)(col & 0xFFU) * inv255;

    const float pi = 3.14159265358979323846f;
    float *dst = g_fir_vk3d.vb_ptr + (size_t)start_vc * FIR_VK3D_VERT_FLOATS;

    for (int i = 0; i < stacks; i++) {
        float t0 = pi * (float)i / (float)stacks;
        float t1 = pi * (float)(i + 1) / (float)stacks;
        float st0 = sinf(t0), ct0 = cosf(t0);
        float st1 = sinf(t1), ct1 = cosf(t1);
        float v0 = (float)i / (float)stacks;
        float v1 = (float)(i + 1) / (float)stacks;

        for (int j = 0; j < slices; j++) {
            float p0 = 2.0f * pi * (float)j / (float)slices;
            float p1 = 2.0f * pi * (float)(j + 1) / (float)slices;
            float sp0 = sinf(p0), cp0 = cosf(p0);
            float sp1 = sinf(p1), cp1 = cosf(p1);
            float u0 = (float)j / (float)slices;
            float u1 = (float)(j + 1) / (float)slices;

            float nx00 = st0 * cp0, ny00 = ct0, nz00 = st0 * sp0;
            float nx01 = st0 * cp1, ny01 = ct0, nz01 = st0 * sp1;
            float nx10 = st1 * cp0, ny10 = ct1, nz10 = st1 * sp0;
            float nx11 = st1 * cp1, ny11 = ct1, nz11 = st1 * sp1;

            float px00 = cx + r * nx00, py00 = cy + r * ny00, pz00 = cz + r * nz00;
            float px01 = cx + r * nx01, py01 = cy + r * ny01, pz01 = cz + r * nz01;
            float px10 = cx + r * nx10, py10 = cy + r * ny10, pz10 = cz + r * nz10;
            float px11 = cx + r * nx11, py11 = cy + r * ny11, pz11 = cz + r * nz11;

            float r00, g00, b00, r01, g01, b01, r10, g10, b10, r11, g11, b11;
            fir_vk3d_shade_vertex(px00, py00, pz00, nx00, ny00, nz00, br, bg, bb, &r00, &g00, &b00);
            fir_vk3d_shade_vertex(px01, py01, pz01, nx01, ny01, nz01, br, bg, bb, &r01, &g01, &b01);
            fir_vk3d_shade_vertex(px10, py10, pz10, nx10, ny10, nz10, br, bg, bb, &r10, &g10, &b10);
            fir_vk3d_shade_vertex(px11, py11, pz11, nx11, ny11, nz11, br, bg, bb, &r11, &g11, &b11);

            FIR_VK3D_WRITE_VERT(dst, px00, py00, pz00, r00, g00, b00, u0, v0, nx00, ny00, nz00);
            FIR_VK3D_WRITE_VERT(dst, px01, py01, pz01, r01, g01, b01, u1, v0, nx01, ny01, nz01);
            FIR_VK3D_WRITE_VERT(dst, px11, py11, pz11, r11, g11, b11, u1, v1, nx11, ny11, nz11);

            FIR_VK3D_WRITE_VERT(dst, px00, py00, pz00, r00, g00, b00, u0, v0, nx00, ny00, nz00);
            FIR_VK3D_WRITE_VERT(dst, px11, py11, pz11, r11, g11, b11, u1, v1, nx11, ny11, nz11);
            FIR_VK3D_WRITE_VERT(dst, px10, py10, pz10, r10, g10, b10, u0, v1, nx10, ny10, nz10);
        }
    }

    fir_vk3d_finalize_3d_tris(start_vc, need_verts);
    return 1;
}

int64_t fir_vk3d_plane(
    int64_t x, int64_t y, int64_t z,
    int64_t w_milli, int64_t d_milli, int64_t tile_uv, int64_t rgb
) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0;
    float w = (float)((double)w_milli * 0.001);
    float d = (float)((double)d_milli * 0.001);
    if (w <= 0.0f || d <= 0.0f) return 0;

    int grid = (g_fir_vk3d_fog_enabled || g_fir_vk3d_mat_spec > 0.0001f) ? 8 : 1;
    uint32_t need_verts = (uint32_t)(grid * grid * 6);
    uint32_t start_vc = g_fir_vk3d.vert_count;
    if (start_vc + need_verts > FIR_VK3D_3D_MAX_VERTS) return 0;

    float cx = (float)((double)x * 0.001);
    float cy = (float)((double)y * 0.001);
    float cz = (float)((double)z * 0.001);
    float uv_rep = (tile_uv > 0) ? (float)tile_uv : 1.0f;

    uint32_t col = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float br = (float)((col >> 16) & 0xFFU) * inv255;
    float bg = (float)((col >> 8)  & 0xFFU) * inv255;
    float bb = (float)(col & 0xFFU) * inv255;

    float x_min = cx - w * 0.5f;
    float z_min = cz - d * 0.5f;
    float inv_g = 1.0f / (float)grid;
    float *dst = g_fir_vk3d.vb_ptr + (size_t)start_vc * FIR_VK3D_VERT_FLOATS;

    for (int iz = 0; iz < grid; iz++) {
        float fz0 = (float)iz * inv_g;
        float fz1 = (float)(iz + 1) * inv_g;
        float pz0 = z_min + fz0 * d;
        float pz1 = z_min + fz1 * d;
        float v0  = fz0 * uv_rep;
        float v1  = fz1 * uv_rep;

        for (int ix = 0; ix < grid; ix++) {
            float fx0 = (float)ix * inv_g;
            float fx1 = (float)(ix + 1) * inv_g;
            float px0 = x_min + fx0 * w;
            float px1 = x_min + fx1 * w;
            float u0  = fx0 * uv_rep;
            float u1  = fx1 * uv_rep;

            float r00, g00, b00, r01, g01, b01, r11, g11, b11, r10, g10, b10;
            fir_vk3d_shade_vertex(px0, cy, pz0, 0.0f, 1.0f, 0.0f, br, bg, bb, &r00, &g00, &b00);
            fir_vk3d_shade_vertex(px0, cy, pz1, 0.0f, 1.0f, 0.0f, br, bg, bb, &r01, &g01, &b01);
            fir_vk3d_shade_vertex(px1, cy, pz1, 0.0f, 1.0f, 0.0f, br, bg, bb, &r11, &g11, &b11);
            fir_vk3d_shade_vertex(px1, cy, pz0, 0.0f, 1.0f, 0.0f, br, bg, bb, &r10, &g10, &b10);

            FIR_VK3D_WRITE_VERT(dst, px0, cy, pz0, r00, g00, b00, u0, v0, 0.0f, 1.0f, 0.0f);
            FIR_VK3D_WRITE_VERT(dst, px0, cy, pz1, r01, g01, b01, u0, v1, 0.0f, 1.0f, 0.0f);
            FIR_VK3D_WRITE_VERT(dst, px1, cy, pz1, r11, g11, b11, u1, v1, 0.0f, 1.0f, 0.0f);

            FIR_VK3D_WRITE_VERT(dst, px0, cy, pz0, r00, g00, b00, u0, v0, 0.0f, 1.0f, 0.0f);
            FIR_VK3D_WRITE_VERT(dst, px1, cy, pz1, r11, g11, b11, u1, v1, 0.0f, 1.0f, 0.0f);
            FIR_VK3D_WRITE_VERT(dst, px1, cy, pz0, r10, g10, b10, u1, v0, 0.0f, 1.0f, 0.0f);
        }
    }

    fir_vk3d_finalize_3d_tris(start_vc, need_verts);
    return 1;
}

int64_t fir_vk3d_cylinder(
    int64_t x, int64_t y, int64_t z,
    int64_t radius_milli, int64_t height_milli, int64_t segments, int64_t rgb
) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0;
    float r = (float)((double)radius_milli * 0.001);
    float h = (float)((double)height_milli * 0.001);
    if (r <= 0.0f || h <= 0.0f) return 0;

    int segs = (int)segments;
    if (segs < 6) segs = 6;
    if (segs > 32) segs = 32;

    uint32_t need_verts = (uint32_t)(segs * 12);
    uint32_t start_vc = g_fir_vk3d.vert_count;
    if (start_vc + need_verts > FIR_VK3D_3D_MAX_VERTS) return 0;

    float cx = (float)((double)x * 0.001);
    float cy = (float)((double)y * 0.001);
    float cz = (float)((double)z * 0.001);
    float y0 = cy - h * 0.5f;
    float y1 = cy + h * 0.5f;

    uint32_t col = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float br = (float)((col >> 16) & 0xFFU) * inv255;
    float bg = (float)((col >> 8)  & 0xFFU) * inv255;
    float bb = (float)(col & 0xFFU) * inv255;

    const float pi = 3.14159265358979323846f;
    float *dst = g_fir_vk3d.vb_ptr + (size_t)start_vc * FIR_VK3D_VERT_FLOATS;

    float rtc, gtc, btc, rbc, gbc, bbc;
    fir_vk3d_shade_vertex(cx, y1, cz, 0.0f,  1.0f, 0.0f, br, bg, bb, &rtc, &gtc, &btc);
    fir_vk3d_shade_vertex(cx, y0, cz, 0.0f, -1.0f, 0.0f, br, bg, bb, &rbc, &gbc, &bbc);

    for (int j = 0; j < segs; j++) {
        float a0 = 2.0f * pi * (float)j / (float)segs;
        float a1 = 2.0f * pi * (float)(j + 1) / (float)segs;
        float c0 = cosf(a0), s0 = sinf(a0);
        float c1 = cosf(a1), s1 = sinf(a1);
        float u0 = (float)j / (float)segs;
        float u1 = (float)(j + 1) / (float)segs;

        float x0 = cx + r * c0, z0 = cz + r * s0;
        float x1 = cx + r * c1, z1 = cz + r * s1;

        /* Side quad (2 tris) with smooth radial normals */
        float rb0, gb0, bb0, rb1, gb1, bb1, rt0, gt0, bt0, rt1, gt1, bt1;
        fir_vk3d_shade_vertex(x0, y0, z0, c0, 0.0f, s0, br, bg, bb, &rb0, &gb0, &bb0);
        fir_vk3d_shade_vertex(x1, y0, z1, c1, 0.0f, s1, br, bg, bb, &rb1, &gb1, &bb1);
        fir_vk3d_shade_vertex(x0, y1, z0, c0, 0.0f, s0, br, bg, bb, &rt0, &gt0, &bt0);
        fir_vk3d_shade_vertex(x1, y1, z1, c1, 0.0f, s1, br, bg, bb, &rt1, &gt1, &bt1);

        FIR_VK3D_WRITE_VERT(dst, x0, y0, z0, rb0, gb0, bb0, u0, 1.0f, c0, 0.0f, s0);
        FIR_VK3D_WRITE_VERT(dst, x1, y1, z1, rt1, gt1, bt1, u1, 0.0f, c1, 0.0f, s1);
        FIR_VK3D_WRITE_VERT(dst, x1, y0, z1, rb1, gb1, bb1, u1, 1.0f, c1, 0.0f, s1);

        FIR_VK3D_WRITE_VERT(dst, x0, y0, z0, rb0, gb0, bb0, u0, 1.0f, c0, 0.0f, s0);
        FIR_VK3D_WRITE_VERT(dst, x0, y1, z0, rt0, gt0, bt0, u0, 0.0f, c0, 0.0f, s0);
        FIR_VK3D_WRITE_VERT(dst, x1, y1, z1, rt1, gt1, bt1, u1, 0.0f, c1, 0.0f, s1);

        /* Top cap (+Y) */
        float rt_e0, gt_e0, bt_e0, rt_e1, gt_e1, bt_e1;
        fir_vk3d_shade_vertex(x0, y1, z0, 0.0f, 1.0f, 0.0f, br, bg, bb, &rt_e0, &gt_e0, &bt_e0);
        fir_vk3d_shade_vertex(x1, y1, z1, 0.0f, 1.0f, 0.0f, br, bg, bb, &rt_e1, &gt_e1, &bt_e1);
        FIR_VK3D_WRITE_VERT(dst, cx, y1, cz, rtc,   gtc,   btc,   0.5f,          0.5f,          0.0f, 1.0f, 0.0f);
        FIR_VK3D_WRITE_VERT(dst, x1, y1, z1, rt_e1, gt_e1, bt_e1, 0.5f + 0.5f*c1, 0.5f + 0.5f*s1, 0.0f, 1.0f, 0.0f);
        FIR_VK3D_WRITE_VERT(dst, x0, y1, z0, rt_e0, gt_e0, bt_e0, 0.5f + 0.5f*c0, 0.5f + 0.5f*s0, 0.0f, 1.0f, 0.0f);

        /* Bottom cap (-Y) */
        float rb_e0, gb_e0, bb_e0, rb_e1, gb_e1, bb_e1;
        fir_vk3d_shade_vertex(x0, y0, z0, 0.0f, -1.0f, 0.0f, br, bg, bb, &rb_e0, &gb_e0, &bb_e0);
        fir_vk3d_shade_vertex(x1, y0, z1, 0.0f, -1.0f, 0.0f, br, bg, bb, &rb_e1, &gb_e1, &bb_e1);
        FIR_VK3D_WRITE_VERT(dst, cx, y0, cz, rbc,   gbc,   bbc,   0.5f,          0.5f,          0.0f, -1.0f, 0.0f);
        FIR_VK3D_WRITE_VERT(dst, x0, y0, z0, rb_e0, gb_e0, bb_e0, 0.5f + 0.5f*c0, 0.5f + 0.5f*s0, 0.0f, -1.0f, 0.0f);
        FIR_VK3D_WRITE_VERT(dst, x1, y0, z1, rb_e1, gb_e1, bb_e1, 0.5f + 0.5f*c1, 0.5f + 0.5f*s1, 0.0f, -1.0f, 0.0f);
    }

    fir_vk3d_finalize_3d_tris(start_vc, need_verts);
    return 1;
}

int64_t fir_vk3d_line(
    int64_t x1, int64_t y1, int64_t z1,
    int64_t x2, int64_t y2, int64_t z2,
    int64_t rgb
) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0;
    uint32_t start_vc = g_fir_vk3d.vert_count;
    if (start_vc + 12U > FIR_VK3D_3D_MAX_VERTS) return 0;

    float p1x = (float)((double)x1 * 0.001);
    float p1y = (float)((double)y1 * 0.001);
    float p1z = (float)((double)z1 * 0.001);
    float p2x = (float)((double)x2 * 0.001);
    float p2y = (float)((double)y2 * 0.001);
    float p2z = (float)((double)z2 * 0.001);

    uint32_t col = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float br = (float)((col >> 16) & 0xFFU) * inv255;
    float bg = (float)((col >> 8)  & 0xFFU) * inv255;
    float bb = (float)(col & 0xFFU) * inv255;

    float r1, g1, b1, r2, g2, b2;
    fir_vk3d_apply_fog(p1x, p1y, p1z, br, bg, bb, &r1, &g1, &b1);
    fir_vk3d_apply_fog(p2x, p2y, p2z, br, bg, bb, &r2, &g2, &b2);

    uint32_t new_vc = fir_vk3d_emit_line_f(
        start_vc, p1x, p1y, p1z, r1, g1, b1, p2x, p2y, p2z, r2, g2, b2, 0.025f);
    if (new_vc <= start_vc) return 0;

    g_fir_vk3d.vert_count = new_vc;
    fir_vk3d_record_batch(start_vc, new_vc - start_vc);
    return 1;
}

int64_t fir_vk3d_sky(int64_t top_rgb, int64_t horizon_rgb, int64_t bottom_rgb) {
    const float inv255 = 1.0f / 255.0f;
    uint32_t tc = (uint32_t)((uint64_t)top_rgb & 0xFFFFFFU);
    uint32_t hc = (uint32_t)((uint64_t)horizon_rgb & 0xFFFFFFU);
    uint32_t bc = (uint32_t)((uint64_t)bottom_rgb & 0xFFFFFFU);
    g_fir_vk3d_sky_top[0] = (float)((tc >> 16) & 0xFFU) * inv255;
    g_fir_vk3d_sky_top[1] = (float)((tc >> 8)  & 0xFFU) * inv255;
    g_fir_vk3d_sky_top[2] = (float)(tc & 0xFFU) * inv255;
    g_fir_vk3d_sky_hor[0] = (float)((hc >> 16) & 0xFFU) * inv255;
    g_fir_vk3d_sky_hor[1] = (float)((hc >> 8)  & 0xFFU) * inv255;
    g_fir_vk3d_sky_hor[2] = (float)(hc & 0xFFU) * inv255;
    g_fir_vk3d_sky_bot[0] = (float)((bc >> 16) & 0xFFU) * inv255;
    g_fir_vk3d_sky_bot[1] = (float)((bc >> 8)  & 0xFFU) * inv255;
    g_fir_vk3d_sky_bot[2] = (float)(bc & 0xFFU) * inv255;
    g_fir_vk3d_sky_enabled = 1;
    return 1;
}

int64_t fir_vk3d_grid(int64_t half_extent_milli, int64_t step_milli, int64_t y_milli, int64_t rgb) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0;
    if (half_extent_milli <= 0 || step_milli <= 0) return 0;

    int64_t n_steps = half_extent_milli / step_milli;
    if (n_steps < 1) n_steps = 1;
    /* Cap safely at max 64 lines per axis (2 * 31 + 1 = 63 <= 64) */
    if (n_steps > 31) n_steps = 31;
    int64_t extent = n_steps * step_milli;

    int32_t saved_tex = g_fir_vk3d.cur_tex;
    g_fir_vk3d.cur_tex = 0;
    for (int64_t i = -n_steps; i <= n_steps; i++) {
        int64_t c = i * step_milli;
        (void)fir_vk3d_line(c, y_milli, -extent, c, y_milli, extent, rgb);
        (void)fir_vk3d_line(-extent, y_milli, c, extent, y_milli, c, rgb);
    }
    g_fir_vk3d.cur_tex = saved_tex;
    return 1;
}

int64_t fir_vk3d_wireframe(int64_t enable) {
    g_fir_vk3d_wireframe = (enable != 0) ? 1 : 0;
    return 1;
}

int64_t fir_vk3d_cull(int64_t mode) {
    g_fir_vk3d_cull_mode = (mode != 0) ? 1 : 0;
    return 1;
}

static const uint8_t FIR_VK3D_ALPHA_5X7[26][7] = {
    { 0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11 }, /* A */
    { 0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E }, /* B */
    { 0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E }, /* C */
    { 0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C }, /* D */
    { 0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F }, /* E */
    { 0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10 }, /* F */
    { 0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F }, /* G */
    { 0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11 }, /* H */
    { 0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E }, /* I */
    { 0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C }, /* J */
    { 0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11 }, /* K */
    { 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F }, /* L */
    { 0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11 }, /* M */
    { 0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11 }, /* N */
    { 0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E }, /* O */
    { 0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10 }, /* P */
    { 0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D }, /* Q */
    { 0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11 }, /* R */
    { 0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E }, /* S */
    { 0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04 }, /* T */
    { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E }, /* U */
    { 0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04 }, /* V */
    { 0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11 }, /* W */
    { 0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11 }, /* X */
    { 0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04 }, /* Y */
    { 0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F }  /* Z */
};

static const uint8_t *fir_vk3d_glyph_5x7(char ch) {
    static const uint8_t g_dot[7]   = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C };
    static const uint8_t g_comma[7] = { 0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08 };
    static const uint8_t g_colon[7] = { 0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00 };
    static const uint8_t g_bang[7]  = { 0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04 };
    static const uint8_t g_quest[7] = { 0x0E, 0x11, 0x01, 0x06, 0x04, 0x00, 0x04 };
    static const uint8_t g_minus[7] = { 0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00 };
    static const uint8_t g_plus[7]  = { 0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00 };
    static const uint8_t g_slash[7] = { 0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10 };
    static const uint8_t g_under[7] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F };
    static const uint8_t g_lparen[7]= { 0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02 };
    static const uint8_t g_rparen[7]= { 0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08 };
    static const uint8_t g_lbrack[7]= { 0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E };
    static const uint8_t g_rbrack[7]= { 0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E };
    static const uint8_t g_eq[7]    = { 0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00 };
    static const uint8_t g_pct[7]   = { 0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13 };
    static const uint8_t g_hash[7]  = { 0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A };

    if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 'a' + 'A');
    if (ch >= 'A' && ch <= 'Z') return FIR_VK3D_ALPHA_5X7[ch - 'A'];
    if (ch >= '0' && ch <= '9') return FIR_VK3D_FONT_5X7[ch - '0'];
    switch (ch) {
        case '.': return g_dot;
        case ',': return g_comma;
        case ':': return g_colon;
        case '!': return g_bang;
        case '?': return g_quest;
        case '-': return g_minus;
        case '+': return g_plus;
        case '/': return g_slash;
        case '_': return g_under;
        case '(': return g_lparen;
        case ')': return g_rparen;
        case '[': return g_lbrack;
        case ']': return g_rbrack;
        case '=': return g_eq;
        case '%': return g_pct;
        case '#': return g_hash;
        default:  return NULL;
    }
}

int64_t fir_vk3d_hud_text(int64_t x, int64_t y, const char *text, int64_t scale, int64_t rgb) {
    if (!g_fir_vk3d.initialized || !text) return 0;
    int64_t sc = scale;
    if (sc < 1) sc = 1;
    if (sc > 16) sc = 16;

    int64_t cx = x;
    int64_t cy = y;
    for (size_t i = 0; text[i] != '\0'; i++) {
        char ch = text[i];
        if (ch == '\n') {
            cx = x;
            cy += 8 * sc;
            continue;
        }
        const uint8_t *glyph = fir_vk3d_glyph_5x7(ch);
        if (glyph) {
            for (int row = 0; row < 7; row++) {
                uint8_t bits = glyph[row];
                for (int col = 0; col < 5; col++) {
                    if (bits & (1U << (4 - col))) {
                        (void)fir_vk3d_hud_rect(
                            (uint64_t)(cx + (int64_t)col * sc),
                            (uint64_t)(cy + (int64_t)row * sc),
                            (uint64_t)sc, (uint64_t)sc,
                            (uint64_t)rgb);
                    }
                }
            }
        }
        cx += 6 * sc;
    }
    return 1;
}

int64_t fir_vk3d_hud_sprite(
    int64_t x, int64_t y, int64_t w, int64_t h,
    int64_t tex_handle, int64_t rgb
) {
    if (!g_fir_vk3d.initialized || !g_fir_vk3d.vb_ptr) return 0;
    if (g_fir_vk3d.swap_w == 0U || g_fir_vk3d.swap_h == 0U) return 0;
    if (w <= 0 || h <= 0) return 0;
    uint32_t hc = g_fir_vk3d.hud_vert_count;
    if (hc + 6U > FIR_VK3D_HUD_MAX_VERTS) return 0;

    int32_t th = 0;
    if (tex_handle >= 1 && tex_handle <= FIR_VK3D_MAX_TEXTURES && g_fir_vk3d.textures[tex_handle].used) {
        th = (int32_t)tex_handle;
    }

    float inv_w = 2.0f / (float)g_fir_vk3d.swap_w;
    float inv_h = 2.0f / (float)g_fir_vk3d.swap_h;
    float x0 = (float)x * inv_w - 1.0f;
    float y0 = (float)y * inv_h - 1.0f;
    float x1 = (float)(x + w) * inv_w - 1.0f;
    float y1 = (float)(y + h) * inv_h - 1.0f;

    uint32_t rect_idx = hc / 6U;
    float z = 0.001f - (float)rect_idx * 0.0000003f;
    if (z < 0.00001f) z = 0.00001f;

    uint32_t col = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float r = (float)((col >> 16) & 0xFFU) * inv255;
    float g = (float)((col >> 8)  & 0xFFU) * inv255;
    float b = (float)(col & 0xFFU) * inv255;

    float *dst = g_fir_vk3d.vb_ptr + (size_t)(FIR_VK3D_3D_MAX_VERTS + hc) * FIR_VK3D_VERT_FLOATS;
    FIR_VK3D_WRITE_VERT(dst, x0, y0, z, r, g, b, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f);
    FIR_VK3D_WRITE_VERT(dst, x1, y0, z, r, g, b, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f);
    FIR_VK3D_WRITE_VERT(dst, x1, y1, z, r, g, b, 1.0f, 1.0f, 0.0f, 0.0f, 1.0f);
    FIR_VK3D_WRITE_VERT(dst, x0, y0, z, r, g, b, 0.0f, 0.0f, 0.0f, 0.0f, 1.0f);
    FIR_VK3D_WRITE_VERT(dst, x1, y1, z, r, g, b, 1.0f, 1.0f, 0.0f, 0.0f, 1.0f);
    FIR_VK3D_WRITE_VERT(dst, x0, y1, z, r, g, b, 0.0f, 1.0f, 0.0f, 0.0f, 1.0f);

    g_fir_vk3d.hud_vert_count = hc + 6U;
    fir_vk3d_record_hud_batch(hc, 6U, th, (th != 0) ? 1U : 0U);
    return 1;
}
