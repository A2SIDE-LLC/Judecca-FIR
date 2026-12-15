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
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#define FIR_VKAPI_PTR __stdcall
#else
#include <dlfcn.h>
#include <fcntl.h>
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
#define FIR_VK_FORMAT_R32G32B32_SFLOAT                       106U
#define FIR_VK_FORMAT_D16_UNORM                              124U
#define FIR_VK_FORMAT_D32_SFLOAT                             126U

#define FIR_VK_IMAGE_TYPE_2D                                 1U
#define FIR_VK_IMAGE_VIEW_TYPE_2D                            1U
#define FIR_VK_IMAGE_TILING_OPTIMAL                          0U
#define FIR_VK_IMAGE_USAGE_TRANSFER_SRC_BIT                  0x00000001U
#define FIR_VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT              0x00000010U
#define FIR_VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT      0x00000020U
#define FIR_VK_IMAGE_ASPECT_COLOR_BIT                        0x00000001U
#define FIR_VK_IMAGE_ASPECT_DEPTH_BIT                        0x00000002U

#define FIR_VK_IMAGE_LAYOUT_UNDEFINED                        0U
#define FIR_VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL         2U
#define FIR_VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL 3U
#define FIR_VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL             6U
#define FIR_VK_IMAGE_LAYOUT_PRESENT_SRC_KHR                  1000001002U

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

#define FIR_VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR                0x00000001U
#define FIR_VK_PRESENT_MODE_FIFO_KHR                         2U
#define FIR_VK_SHARING_MODE_CONCURRENT                       1U
#define FIR_VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT  0x00000002U
#define FIR_VK_COMMAND_BUFFER_LEVEL_PRIMARY                  0U
#define FIR_VK_FENCE_CREATE_SIGNALED_BIT                     0x00000001U
#define FIR_VK_QUEUE_FAMILY_IGNORED                          (~0U)

#define FIR_VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT                0x00000001U
#define FIR_VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT       0x00000100U
#define FIR_VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT    0x00000400U
#define FIR_VK_PIPELINE_STAGE_TRANSFER_BIT                   0x00001000U
#define FIR_VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT             0x00002000U

#define FIR_VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT             0x00000100U
#define FIR_VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT     0x00000400U
#define FIR_VK_ACCESS_TRANSFER_READ_BIT                      0x00000800U
#define FIR_VK_ACCESS_MEMORY_READ_BIT                        0x00008000U

#define FIR_VK_SUBOPTIMAL_KHR                                1000001003
#define FIR_VK_ERROR_OUT_OF_DATE_KHR                         (-1000001004)

/* SDL2 constants for dynamic Vulkan windowing */
#define FIR_VK3D_SDL_INIT_VIDEO                              0x00000020U
#define FIR_VK3D_SDL_WINPOS_CENTERED                         0x2FFF0000
#define FIR_VK3D_SDL_WINDOW_SHOWN                            0x00000004U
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

/* Embedded SPIR-V 1.0 Shaders (compiled via glslc --target-env=vulkan1.0 -O, validated via spirv-val) */
static const uint32_t FIR_VK3D_VERT_SPV[238] = {
    0x07230203U, 0x00010000U, 0x000D000BU, 0x00000027U, 0x00000000U, 0x00020011U,
    0x00000001U, 0x0006000BU, 0x00000001U, 0x4C534C47U, 0x6474732EU, 0x3035342EU,
    0x00000000U, 0x0003000EU, 0x00000000U, 0x00000001U, 0x0009000FU, 0x00000000U,
    0x00000004U, 0x6E69616DU, 0x00000000U, 0x0000000DU, 0x00000019U, 0x00000024U,
    0x00000025U, 0x00030047U, 0x0000000BU, 0x00000002U, 0x00050048U, 0x0000000BU,
    0x00000000U, 0x0000000BU, 0x00000000U, 0x00050048U, 0x0000000BU, 0x00000001U,
    0x0000000BU, 0x00000001U, 0x00050048U, 0x0000000BU, 0x00000002U, 0x0000000BU,
    0x00000003U, 0x00050048U, 0x0000000BU, 0x00000003U, 0x0000000BU, 0x00000004U,
    0x00030047U, 0x00000011U, 0x00000002U, 0x00040048U, 0x00000011U, 0x00000000U,
    0x00000005U, 0x00050048U, 0x00000011U, 0x00000000U, 0x00000007U, 0x00000010U,
    0x00050048U, 0x00000011U, 0x00000000U, 0x00000023U, 0x00000000U, 0x00040047U,
    0x00000019U, 0x0000001EU, 0x00000000U, 0x00040047U, 0x00000024U, 0x0000001EU,
    0x00000000U, 0x00040047U, 0x00000025U, 0x0000001EU, 0x00000001U, 0x00020013U,
    0x00000002U, 0x00030021U, 0x00000003U, 0x00000002U, 0x00030016U, 0x00000006U,
    0x00000020U, 0x00040017U, 0x00000007U, 0x00000006U, 0x00000004U, 0x00040015U,
    0x00000008U, 0x00000020U, 0x00000000U, 0x0004002BU, 0x00000008U, 0x00000009U,
    0x00000001U, 0x0004001CU, 0x0000000AU, 0x00000006U, 0x00000009U, 0x0006001EU,
    0x0000000BU, 0x00000007U, 0x00000006U, 0x0000000AU, 0x0000000AU, 0x00040020U,
    0x0000000CU, 0x00000003U, 0x0000000BU, 0x0004003BU, 0x0000000CU, 0x0000000DU,
    0x00000003U, 0x00040015U, 0x0000000EU, 0x00000020U, 0x00000001U, 0x0004002BU,
    0x0000000EU, 0x0000000FU, 0x00000000U, 0x00040018U, 0x00000010U, 0x00000007U,
    0x00000004U, 0x0003001EU, 0x00000011U, 0x00000010U, 0x00040020U, 0x00000012U,
    0x00000009U, 0x00000011U, 0x0004003BU, 0x00000012U, 0x00000013U, 0x00000009U,
    0x00040020U, 0x00000014U, 0x00000009U, 0x00000010U, 0x00040017U, 0x00000017U,
    0x00000006U, 0x00000003U, 0x00040020U, 0x00000018U, 0x00000001U, 0x00000017U,
    0x0004003BU, 0x00000018U, 0x00000019U, 0x00000001U, 0x0004002BU, 0x00000006U,
    0x0000001BU, 0x3F800000U, 0x00040020U, 0x00000021U, 0x00000003U, 0x00000007U,
    0x00040020U, 0x00000023U, 0x00000003U, 0x00000017U, 0x0004003BU, 0x00000023U,
    0x00000024U, 0x00000003U, 0x0004003BU, 0x00000018U, 0x00000025U, 0x00000001U,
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
    0x00000024U, 0x00000026U, 0x000100FDU, 0x00010038U,
};

static const uint32_t FIR_VK3D_FRAG_SPV[108] = {
    0x07230203U, 0x00010000U, 0x000D000BU, 0x00000013U, 0x00000000U, 0x00020011U,
    0x00000001U, 0x0006000BU, 0x00000001U, 0x4C534C47U, 0x6474732EU, 0x3035342EU,
    0x00000000U, 0x0003000EU, 0x00000000U, 0x00000001U, 0x0007000FU, 0x00000004U,
    0x00000004U, 0x6E69616DU, 0x00000000U, 0x00000009U, 0x0000000CU, 0x00030010U,
    0x00000004U, 0x00000007U, 0x00040047U, 0x00000009U, 0x0000001EU, 0x00000000U,
    0x00040047U, 0x0000000CU, 0x0000001EU, 0x00000000U, 0x00020013U, 0x00000002U,
    0x00030021U, 0x00000003U, 0x00000002U, 0x00030016U, 0x00000006U, 0x00000020U,
    0x00040017U, 0x00000007U, 0x00000006U, 0x00000004U, 0x00040020U, 0x00000008U,
    0x00000003U, 0x00000007U, 0x0004003BU, 0x00000008U, 0x00000009U, 0x00000003U,
    0x00040017U, 0x0000000AU, 0x00000006U, 0x00000003U, 0x00040020U, 0x0000000BU,
    0x00000001U, 0x0000000AU, 0x0004003BU, 0x0000000BU, 0x0000000CU, 0x00000001U,
    0x0004002BU, 0x00000006U, 0x0000000EU, 0x3F800000U, 0x00050036U, 0x00000002U,
    0x00000004U, 0x00000000U, 0x00000003U, 0x000200F8U, 0x00000005U, 0x0004003DU,
    0x0000000AU, 0x0000000DU, 0x0000000CU, 0x00050051U, 0x00000006U, 0x0000000FU,
    0x0000000DU, 0x00000000U, 0x00050051U, 0x00000006U, 0x00000010U, 0x0000000DU,
    0x00000001U, 0x00050051U, 0x00000006U, 0x00000011U, 0x0000000DU, 0x00000002U,
    0x00070050U, 0x00000007U, 0x00000012U, 0x0000000FU, 0x00000010U, 0x00000011U,
    0x0000000EU, 0x0003003EU, 0x00000009U, 0x00000012U, 0x000100FDU, 0x00010038U,
};

#define FIR_VK3D_MAX_SWAP_IMGS 8
#define FIR_VK3D_MAX_VERTS     262144U
#define FIR_VK3D_HUD_MAX_VERTS 16384U
#define FIR_VK3D_3D_MAX_VERTS  (FIR_VK3D_MAX_VERTS - FIR_VK3D_HUD_MAX_VERTS)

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
    int               swap_is_bgra;
    int               can_transfer_src;
    uint32_t          swap_w;
    uint32_t          swap_h;
    uint32_t          swap_img_count;
    FirVkImage        swap_imgs[FIR_VK3D_MAX_SWAP_IMGS];
    FirVkImageView    swap_views[FIR_VK3D_MAX_SWAP_IMGS];
    FirVkFramebuffer  framebuffers[FIR_VK3D_MAX_SWAP_IMGS];

    uint32_t          depth_format;
    FirVkImage        depth_img;
    FirVkDeviceMemory depth_mem;
    FirVkImageView    depth_view;

    FirVkRenderPass     render_pass;
    FirVkShaderModule   vert_mod;
    FirVkShaderModule   frag_mod;
    FirVkPipelineLayout pipe_layout;
    FirVkPipeline       pipeline;

    FirVkCommandPool   cmd_pool;
    FirVkCommandBuffer cmd_buf;
    FirVkSemaphore     img_avail_sem;
    FirVkSemaphore     render_done_sem;
    FirVkFence         in_flight_fence;

    /* Persistent mapped host-visible vertex buffer (6 floats per vertex: x,y,z,r,g,b) */
    FirVkBuffer       vb_buf;
    FirVkDeviceMemory vb_mem;
    float            *vb_ptr;
    uint32_t          vert_count;
    uint32_t          hud_vert_count;

    /* Frame state */
    float    clear_r;
    float    clear_g;
    float    clear_b;
    float    mvp[16];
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
} FirVk3dState;

static FirVk3dState g_fir_vk3d;

/* Directional light vector (normalized; persists across fir_vk3d_open) */
static float g_fir_vk3d_light_dir[3] = { 0.35478791f, 0.86162778f, 0.35478791f };

/* Custom SPIR-V shader override buffers (persists across fir_vk3d_open) */
static uint32_t *g_fir_vk3d_custom_vert_spv  = NULL;
static size_t    g_fir_vk3d_custom_vert_size = 0;
static uint32_t *g_fir_vk3d_custom_frag_spv  = NULL;
static size_t    g_fir_vk3d_custom_frag_size = 0;

static float fir_vk3d_shade_normal(float nx, float ny, float nz) {
    float d = nx * g_fir_vk3d_light_dir[0]
            + ny * g_fir_vk3d_light_dir[1]
            + nz * g_fir_vk3d_light_dir[2];
    if (d < 0.25f) d = 0.25f;
    if (d > 1.0f) d = 1.0f;
    return d;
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

static void fir_vk3d_cleanup(void) {
    if (g_fir_vk3d.device && g_fir_vk3d.vkDeviceWaitIdle) {
        g_fir_vk3d.vkDeviceWaitIdle(g_fir_vk3d.device);
    }
    if (g_fir_vk3d.device) {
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
        for (uint32_t i = 0; i < g_fir_vk3d.swap_img_count; i++) {
            if (g_fir_vk3d.framebuffers[i] && g_fir_vk3d.vkDestroyFramebuffer) {
                g_fir_vk3d.vkDestroyFramebuffer(g_fir_vk3d.device, g_fir_vk3d.framebuffers[i], NULL);
            }
        }
        if (g_fir_vk3d.render_pass && g_fir_vk3d.vkDestroyRenderPass) {
            g_fir_vk3d.vkDestroyRenderPass(g_fir_vk3d.device, g_fir_vk3d.render_pass, NULL);
        }
        if (g_fir_vk3d.depth_view && g_fir_vk3d.vkDestroyImageView) {
            g_fir_vk3d.vkDestroyImageView(g_fir_vk3d.device, g_fir_vk3d.depth_view, NULL);
        }
        if (g_fir_vk3d.depth_img && g_fir_vk3d.vkDestroyImage) {
            g_fir_vk3d.vkDestroyImage(g_fir_vk3d.device, g_fir_vk3d.depth_img, NULL);
        }
        if (g_fir_vk3d.depth_mem && g_fir_vk3d.vkFreeMemory) {
            g_fir_vk3d.vkFreeMemory(g_fir_vk3d.device, g_fir_vk3d.depth_mem, NULL);
        }
        for (uint32_t i = 0; i < g_fir_vk3d.swap_img_count; i++) {
            if (g_fir_vk3d.swap_views[i] && g_fir_vk3d.vkDestroyImageView) {
                g_fir_vk3d.vkDestroyImageView(g_fir_vk3d.device, g_fir_vk3d.swap_views[i], NULL);
            }
        }
        if (g_fir_vk3d.swapchain && g_fir_vk3d.vkDestroySwapchainKHR) {
            g_fir_vk3d.vkDestroySwapchainKHR(g_fir_vk3d.device, g_fir_vk3d.swapchain, NULL);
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

uint64_t fir_vk3d_camera(uint64_t x, uint64_t y, uint64_t z, uint64_t yaw, uint64_t pitch) {
    if (!g_fir_vk3d.initialized) return 0ULL;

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

    /* Vulkan clip-space perspective matrix: Y-flipped, Z in [0, 1] */
    float aspect = (g_fir_vk3d.swap_h > 0)
        ? ((float)g_fir_vk3d.swap_w / (float)g_fir_vk3d.swap_h)
        : 1.6f;
    float f = 1.6129032f; /* 1.0 / 0.62 -> ~63.6 deg vertical FOV */
    float zn = 0.1f;
    float zf = 200.0f;

    float proj[16];
    memset(proj, 0, sizeof(proj));
    proj[0]  = f / aspect;
    proj[5]  = -f;
    proj[10] = zf / (zn - zf);
    proj[11] = -1.0f;
    proj[14] = (zn * zf) / (zn - zf);

    fir_vk3d_mat4_mul(g_fir_vk3d.mvp, proj, view);
    return 1ULL;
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
        w, h, FIR_VK3D_SDL_WINDOW_VULKAN | FIR_VK3D_SDL_WINDOW_SHOWN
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
#undef FIR_VK3D_LOAD_DEV

    g_fir_vk3d.vkGetDeviceQueue(g_fir_vk3d.device, g_fir_vk3d.graphics_qf, 0, &g_fir_vk3d.graphics_queue);
    g_fir_vk3d.vkGetDeviceQueue(g_fir_vk3d.device, g_fir_vk3d.present_qf, 0, &g_fir_vk3d.present_queue);

    /* Query surface capabilities & formats */
    FirVkSurfaceCapabilitiesKHR caps;
    memset(&caps, 0, sizeof(caps));
    if (g_fir_vk3d.vkGetPhysicalDeviceSurfaceCapabilitiesKHR(g_fir_vk3d.phys_dev, g_fir_vk3d.surface, &caps) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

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
    g_fir_vk3d.swap_is_bgra = (chosen_fmt.format == FIR_VK_FORMAT_B8G8R8A8_UNORM ||
                               chosen_fmt.format == FIR_VK_FORMAT_B8G8R8A8_SRGB);

    uint32_t sw = (uint32_t)w, sh = (uint32_t)h;
    if (caps.currentExtent.width != 0xFFFFFFFFU && caps.currentExtent.width > 0 && caps.currentExtent.height > 0) {
        sw = caps.currentExtent.width;
        sh = caps.currentExtent.height;
    } else {
        if (sw < caps.minImageExtent.width)  sw = caps.minImageExtent.width;
        if (sw > caps.maxImageExtent.width)  sw = caps.maxImageExtent.width;
        if (sh < caps.minImageExtent.height) sh = caps.minImageExtent.height;
        if (sh > caps.maxImageExtent.height) sh = caps.maxImageExtent.height;
    }
    if (sw == 0U || sh == 0U) {
        fir_vk3d_cleanup();
        return 0ULL;
    }
    g_fir_vk3d.swap_w = sw;
    g_fir_vk3d.swap_h = sh;

    uint32_t img_count = caps.minImageCount + 1U;
    if (caps.maxImageCount > 0U && img_count > caps.maxImageCount) {
        img_count = caps.maxImageCount;
    }
    if (img_count > FIR_VK3D_MAX_SWAP_IMGS) img_count = FIR_VK3D_MAX_SWAP_IMGS;

    FirVkFlags swap_usage = FIR_VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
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
    sc_ci.imageFormat = chosen_fmt.format;
    sc_ci.imageColorSpace = chosen_fmt.colorSpace;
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
        fir_vk3d_cleanup();
        return 0ULL;
    }

    uint32_t actual_imgs = 0;
    g_fir_vk3d.vkGetSwapchainImagesKHR(g_fir_vk3d.device, g_fir_vk3d.swapchain, &actual_imgs, NULL);
    if (actual_imgs == 0 || actual_imgs > FIR_VK3D_MAX_SWAP_IMGS) {
        fir_vk3d_cleanup();
        return 0ULL;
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
            fir_vk3d_cleanup();
            return 0ULL;
        }
    }

    /* Depth image (D32_SFLOAT with D16_UNORM fallback) */
    FirVkFormatProperties dfp;
    memset(&dfp, 0, sizeof(dfp));
    g_fir_vk3d.vkGetPhysicalDeviceFormatProperties(g_fir_vk3d.phys_dev, FIR_VK_FORMAT_D32_SFLOAT, &dfp);
    if (dfp.optimalTilingFeatures & FIR_VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) {
        g_fir_vk3d.depth_format = FIR_VK_FORMAT_D32_SFLOAT;
    } else {
        g_fir_vk3d.depth_format = FIR_VK_FORMAT_D16_UNORM;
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
        fir_vk3d_cleanup();
        return 0ULL;
    }

    FirVkMemoryRequirements dreq;
    memset(&dreq, 0, sizeof(dreq));
    g_fir_vk3d.vkGetImageMemoryRequirements(g_fir_vk3d.device, g_fir_vk3d.depth_img, &dreq);
    int dmem_idx = fir_vk3d_find_mem_type(dreq.memoryTypeBits, FIR_VK_MEM_PROP_DEVICE_LOCAL_BIT);
    if (dmem_idx < 0) dmem_idx = fir_vk3d_find_mem_type(dreq.memoryTypeBits, 0U);
    if (dmem_idx < 0) {
        fir_vk3d_cleanup();
        return 0ULL;
    }
    FirVkMemoryAllocateInfo dmai;
    memset(&dmai, 0, sizeof(dmai));
    dmai.sType = FIR_VK_STYPE_MEMORY_ALLOCATE_INFO;
    dmai.allocationSize = dreq.size;
    dmai.memoryTypeIndex = (uint32_t)dmem_idx;
    if (g_fir_vk3d.vkAllocateMemory(g_fir_vk3d.device, &dmai, NULL, &g_fir_vk3d.depth_mem) != FIR_VK_SUCCESS ||
        g_fir_vk3d.vkBindImageMemory(g_fir_vk3d.device, g_fir_vk3d.depth_img, g_fir_vk3d.depth_mem, 0) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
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
        fir_vk3d_cleanup();
        return 0ULL;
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

    /* Framebuffers */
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
            fir_vk3d_cleanup();
            return 0ULL;
        }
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

    /* Pipeline Layout (64-byte vertex push constant for mat4 uMVP) */
    FirVkPushConstantRange pcr;
    pcr.stageFlags = FIR_VK_SHADER_STAGE_VERTEX_BIT;
    pcr.offset = 0;
    pcr.size = 64;

    FirVkPipelineLayoutCreateInfo pl_ci;
    memset(&pl_ci, 0, sizeof(pl_ci));
    pl_ci.sType = FIR_VK_STYPE_PIPELINE_LAYOUT_CREATE_INFO;
    pl_ci.pushConstantRangeCount = 1;
    pl_ci.pPushConstantRanges = &pcr;
    if (g_fir_vk3d.vkCreatePipelineLayout(g_fir_vk3d.device, &pl_ci, NULL, &g_fir_vk3d.pipe_layout) != FIR_VK_SUCCESS) {
        fir_vk3d_cleanup();
        return 0ULL;
    }

    /* Graphics Pipeline */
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

    FirVkVertexInputBindingDescription vbind = { 0U, 24U, FIR_VK_VERTEX_INPUT_RATE_VERTEX };
    FirVkVertexInputAttributeDescription vattrs[2] = {
        { 0U, 0U, FIR_VK_FORMAT_R32G32B32_SFLOAT, 0U },
        { 1U, 0U, FIR_VK_FORMAT_R32G32B32_SFLOAT, 12U }
    };
    FirVkPipelineVertexInputStateCreateInfo vi_ci;
    memset(&vi_ci, 0, sizeof(vi_ci));
    vi_ci.sType = FIR_VK_STYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;
    vi_ci.vertexBindingDescriptionCount = 1;
    vi_ci.pVertexBindingDescriptions = &vbind;
    vi_ci.vertexAttributeDescriptionCount = 2;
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

    /* Host-visible coherent dynamic vertex buffer (262,144 verts * 24 bytes = ~6 MB) */
    FirVkDeviceSize vb_size = (FirVkDeviceSize)FIR_VK3D_MAX_VERTS * 24ULL;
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
           (unsigned)sw, (unsigned)sh, (unsigned)actual_imgs);
    fflush(stdout);
    return 1ULL;
}

uint64_t fir_vk3d_begin(uint64_t sky_rgb) {
    if (!g_fir_vk3d.initialized) return 0ULL;
    g_fir_vk3d.vert_count = 0;
    g_fir_vk3d.hud_vert_count = 0;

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

#define FIR_VK3D_WRITE_QUAD(dst, ax, ay, az, bx, by, bz, cx_, cy_, cz_, dx, dy, dz, cr, cg, cb) \
    do { \
        (dst)[0]  = (ax);  (dst)[1]  = (ay);  (dst)[2]  = (az);  (dst)[3]  = (cr); (dst)[4]  = (cg); (dst)[5]  = (cb); \
        (dst)[6]  = (bx);  (dst)[7]  = (by);  (dst)[8]  = (bz);  (dst)[9]  = (cr); (dst)[10] = (cg); (dst)[11] = (cb); \
        (dst)[12] = (cx_); (dst)[13] = (cy_); (dst)[14] = (cz_); (dst)[15] = (cr); (dst)[16] = (cg); (dst)[17] = (cb); \
        (dst)[18] = (ax);  (dst)[19] = (ay);  (dst)[20] = (az);  (dst)[21] = (cr); (dst)[22] = (cg); (dst)[23] = (cb); \
        (dst)[24] = (cx_); (dst)[25] = (cy_); (dst)[26] = (cz_); (dst)[27] = (cr); (dst)[28] = (cg); (dst)[29] = (cb); \
        (dst)[30] = (dx);  (dst)[31] = (dy);  (dst)[32] = (dz);  (dst)[33] = (cr); (dst)[34] = (cg); (dst)[35] = (cb); \
        (dst) += 36; \
    } while (0)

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

    /* Precompute Lambertian shaded face (r, g, b) triples once per box */
    uint32_t rgb = (uint32_t)(color & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float br = (float)((rgb >> 16) & 0xFFU) * inv255;
    float bg = (float)((rgb >> 8)  & 0xFFU) * inv255;
    float bb = (float)(rgb & 0xFFU) * inv255;

    float s_top    = fir_vk3d_shade_normal( 0.0f,  1.0f,  0.0f);
    float s_bottom = fir_vk3d_shade_normal( 0.0f, -1.0f,  0.0f);
    float s_front  = fir_vk3d_shade_normal( 0.0f,  0.0f,  1.0f);
    float s_back   = fir_vk3d_shade_normal( 0.0f,  0.0f, -1.0f);
    float s_right  = fir_vk3d_shade_normal( 1.0f,  0.0f,  0.0f);
    float s_left   = fir_vk3d_shade_normal(-1.0f,  0.0f,  0.0f);

    float rt = br * s_top,    gt = bg * s_top,    bt  = bb * s_top;
    float rb = br * s_bottom, gb = bg * s_bottom, bbt = bb * s_bottom;
    float rf = br * s_front,  gf = bg * s_front,  bf  = bb * s_front;
    float rk = br * s_back,   gk = bg * s_back,   bk  = bb * s_back;
    float rr = br * s_right,  gr = bg * s_right,  brr = bb * s_right;
    float rl = br * s_left,   gl = bg * s_left,   bl  = bb * s_left;

    float x0 = cx - hx, x1 = cx + hx;
    float y0 = cy - hy, y1 = cy + hy;
    float z0 = cz - hz, z1 = cz + hz;

    /* Direct sequential write of 36 vertices (6 faces) with single bounds check */
    float *dst = g_fir_vk3d.vb_ptr + (size_t)vc * 6U;
    /* Top (+Y) */
    FIR_VK3D_WRITE_QUAD(dst, x0, y1, z0, x0, y1, z1, x1, y1, z1, x1, y1, z0, rt, gt, bt);
    /* Bottom (-Y) -> tri1(x0z0, x1z1, x0z1), tri2(x0z0, x1z0, x1z1) */
    dst[0]  = x0; dst[1]  = y0; dst[2]  = z0; dst[3]  = rb; dst[4]  = gb; dst[5]  = bbt;
    dst[6]  = x1; dst[7]  = y0; dst[8]  = z1; dst[9]  = rb; dst[10] = gb; dst[11] = bbt;
    dst[12] = x0; dst[13] = y0; dst[14] = z1; dst[15] = rb; dst[16] = gb; dst[17] = bbt;
    dst[18] = x0; dst[19] = y0; dst[20] = z0; dst[21] = rb; dst[22] = gb; dst[23] = bbt;
    dst[24] = x1; dst[25] = y0; dst[26] = z0; dst[27] = rb; dst[28] = gb; dst[29] = bbt;
    dst[30] = x1; dst[31] = y0; dst[32] = z1; dst[33] = rb; dst[34] = gb; dst[35] = bbt;
    dst += 36;
    /* Front (+Z) */
    FIR_VK3D_WRITE_QUAD(dst, x0, y0, z1, x1, y0, z1, x1, y1, z1, x0, y1, z1, rf, gf, bf);
    /* Back (-Z) */
    FIR_VK3D_WRITE_QUAD(dst, x1, y0, z0, x0, y0, z0, x0, y1, z0, x1, y1, z0, rk, gk, bk);
    /* Right (+X) */
    FIR_VK3D_WRITE_QUAD(dst, x1, y0, z1, x1, y0, z0, x1, y1, z0, x1, y1, z1, rr, gr, brr);
    /* Left (-X) */
    FIR_VK3D_WRITE_QUAD(dst, x0, y0, z0, x0, y0, z1, x0, y1, z1, x0, y1, z0, rl, gl, bl);

    g_fir_vk3d.vert_count = vc + 36U;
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

    float *dst = g_fir_vk3d.vb_ptr + (size_t)(FIR_VK3D_3D_MAX_VERTS + hc) * 6U;
    FIR_VK3D_WRITE_QUAD(dst, x0, y0, z, x1, y0, z, x1, y1, z, x0, y1, z, r, g, b);

    g_fir_vk3d.hud_vert_count = hc + 6U;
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

    g_fir_vk3d.vkWaitForFences(g_fir_vk3d.device, 1, &g_fir_vk3d.in_flight_fence, 1U, ~0ULL);

    uint32_t img_idx = 0;
    FirVkResult acq = g_fir_vk3d.vkAcquireNextImageKHR(
        g_fir_vk3d.device, g_fir_vk3d.swapchain, ~0ULL,
        g_fir_vk3d.img_avail_sem, 0, &img_idx);
    if (acq == FIR_VK_ERROR_OUT_OF_DATE_KHR) {
        /* Swapchain resized / out-of-date: skip frame cleanly without resetting fence */
        return 1ULL;
    }
    if (acq != FIR_VK_SUCCESS && acq != FIR_VK_SUBOPTIMAL_KHR) {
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
    if (g_fir_vk3d.vert_count > 0U || g_fir_vk3d.hud_vert_count > 0U) {
        FirVkDeviceSize off0 = 0;
        g_fir_vk3d.vkCmdBindVertexBuffers(g_fir_vk3d.cmd_buf, 0, 1, &g_fir_vk3d.vb_buf, &off0);
        if (g_fir_vk3d.vert_count > 0U) {
            g_fir_vk3d.vkCmdPushConstants(
                g_fir_vk3d.cmd_buf, g_fir_vk3d.pipe_layout,
                FIR_VK_SHADER_STAGE_VERTEX_BIT, 0, 64, g_fir_vk3d.mvp);
            g_fir_vk3d.vkCmdDraw(g_fir_vk3d.cmd_buf, g_fir_vk3d.vert_count, 1, 0, 0);
        }
        if (g_fir_vk3d.hud_vert_count > 0U) {
            static const float id_mvp[16] = {
                1.0f, 0.0f, 0.0f, 0.0f,
                0.0f, 1.0f, 0.0f, 0.0f,
                0.0f, 0.0f, 1.0f, 0.0f,
                0.0f, 0.0f, 0.0f, 1.0f
            };
            g_fir_vk3d.vkCmdPushConstants(
                g_fir_vk3d.cmd_buf, g_fir_vk3d.pipe_layout,
                FIR_VK_SHADER_STAGE_VERTEX_BIT, 0, 64, id_mvp);
            g_fir_vk3d.vkCmdDraw(
                g_fir_vk3d.cmd_buf, g_fir_vk3d.hud_vert_count, 1,
                FIR_VK3D_3D_MAX_VERTS, 0);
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
    if (pres != FIR_VK_SUCCESS &&
        pres != FIR_VK_SUBOPTIMAL_KHR &&
        pres != FIR_VK_ERROR_OUT_OF_DATE_KHR) {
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

int64_t fir_vk3d_light(int64_t dx_milli, int64_t dy_milli, int64_t dz_milli) {
    double dx = (double)dx_milli * 0.001;
    double dy = (double)dy_milli * 0.001;
    double dz = (double)dz_milli * 0.001;
    double len = sqrt(dx * dx + dy * dy + dz * dz);
    if (len < 1e-9) return 0;
    g_fir_vk3d_light_dir[0] = (float)(dx / len);
    g_fir_vk3d_light_dir[1] = (float)(dy / len);
    g_fir_vk3d_light_dir[2] = (float)(dz / len);
    return 1;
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
    float shade = 0.25f;
    if (nlen > 1e-7f) {
        float inv_n = 1.0f / nlen;
        shade = fir_vk3d_shade_normal(nx * inv_n, ny * inv_n, nz * inv_n);
    }

    uint32_t c = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float inv255 = 1.0f / 255.0f;
    float cr = (float)((c >> 16) & 0xFFU) * inv255 * shade;
    float cg = (float)((c >> 8)  & 0xFFU) * inv255 * shade;
    float cb = (float)(c & 0xFFU)         * inv255 * shade;

    float *dst = g_fir_vk3d.vb_ptr + (size_t)vc * 6U;
    dst[0]  = px0; dst[1]  = py0; dst[2]  = pz0; dst[3]  = cr; dst[4]  = cg; dst[5]  = cb;
    dst[6]  = px1; dst[7]  = py1; dst[8]  = pz1; dst[9]  = cr; dst[10] = cg; dst[11] = cb;
    dst[12] = px2; dst[13] = py2; dst[14] = pz2; dst[15] = cr; dst[16] = cg; dst[17] = cb;

    g_fir_vk3d.vert_count = vc + 3U;
    return 1;
}

static uint32_t *fir_vk3d_read_spirv_file(const char *path, size_t *out_size) {
    if (!path || path[0] == '\0' || !out_size) return NULL;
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
