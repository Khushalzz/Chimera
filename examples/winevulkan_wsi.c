/* Source-owned diagnostic only: query actual WineVulkan instance extensions. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef struct { char extensionName[256]; uint32_t specVersion; } VkExtensionProperties;
typedef int32_t (WINAPI *enumerate_fn)(const char *, uint32_t *, VkExtensionProperties *);
int main(void) {
    HMODULE loader=LoadLibraryW(L"vulkan-1.dll");
    if(!loader) { fprintf(stderr,"LoadLibrary vulkan-1.dll failed: %lu\n",GetLastError()); return 2; }
    enumerate_fn enumerate=(enumerate_fn)(void *)GetProcAddress(loader,"vkEnumerateInstanceExtensionProperties");
    if (!enumerate) { fprintf(stderr,"Missing enumeration function\n"); return 3; }
    uint32_t n=0;
    if(enumerate(NULL,&n,NULL)!=0 || n==0 || n>4096) {fprintf(stderr,"Extension count failed %u\n",n);return 4;}
    VkExtensionProperties *extensions=(VkExtensionProperties*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,n*sizeof(*extensions));
    if(!extensions) return 5;
    if(enumerate(NULL,&n,extensions)!=0) return 6;
    int surface=0, win32=0;
    for(uint32_t i=0;i<n;i++){
      if(strcmp(extensions[i].extensionName,"VK_KHR_surface")==0) surface=1;
      if(strcmp(extensions[i].extensionName,"VK_KHR_win32_surface")==0) win32=1;
    }
    printf("WineVulkan extension count=%u VK_KHR_surface=%d VK_KHR_win32_surface=%d\n",n,surface,win32);
    HeapFree(GetProcessHeap(),0,extensions);
    FreeLibrary(loader);
    return surface&&win32?0:7;
}
