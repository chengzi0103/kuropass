#ifndef VEYL_FFI_H
#define VEYL_FFI_H

#include <stdint.h>

typedef struct VeylHandle VeylHandle;

VeylHandle *veyl_open(const char *db_path);
char *veyl_call(VeylHandle *handle, const char *req_json);
void veyl_free_string(char *ptr);
void veyl_close(VeylHandle *handle);

#endif
