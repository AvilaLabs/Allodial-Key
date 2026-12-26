#ifndef __LIBJADE_ESP_PARTITION__
#define __LIBJADE_ESP_PARTITION__ 1

#include <esp_err.h>

typedef struct esp_partition {
    size_t size;
} esp_partition_t;

typedef struct esp_image_header {
    int chip_id;
} esp_image_header_t;
typedef void* esp_image_segment_header_t;

// One partition is there, for the list of sites (nvs_flash.c).  Reading any other gives nothing
typedef int esp_partition_type_t;
typedef int esp_partition_subtype_t;
#define ESP_PARTITION_TYPE_DATA 1

const esp_partition_t* esp_partition_find_first(
    esp_partition_type_t type, esp_partition_subtype_t subtype, const char* label);
esp_err_t esp_partition_read(const esp_partition_t* p, size_t offset, void* dst, size_t size);
esp_err_t esp_partition_write(const esp_partition_t* p, size_t offset, const void* src, size_t size);
esp_err_t esp_partition_erase_range(const esp_partition_t* p, size_t offset, size_t size);

// TODO: This belongs in esp_efuse.h if we ever want to mock it properly
static inline bool esp_efuse_check_secure_version(uint32_t version) { return true; }
#endif // __LIBJADE_ESP_PARTITION__
