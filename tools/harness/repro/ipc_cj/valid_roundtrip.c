/* Regression client for the IPC CJ byte-array FFI after applying the suggested
 * patch (ipc_cj_array_null_validation).
 *
 * It drives only exported ABI symbols and checks two properties:
 *   1. a valid byte array (len>0, non-null data) can still be written and read
 *      back with identical length and bytes;
 *   2. the len=0 / data=NULL control still returns write_error=0.
 *
 * Usage: valid_roundtrip <path-to-libcj_ipc_ffi.z.so>
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int8_t *data;
    uint32_t len;
} CJByteArray;

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc != 2) {
        return 2;
    }
    void *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        fprintf(stderr, "load_error=%s\n", dlerror());
        return 3;
    }
    int64_t (*create)(void) = (int64_t (*)(void))dlsym(library, "FfiRpcMessageSequenceImplCreate");
    void (*write_array)(int64_t, CJByteArray, int32_t *) =
        (void (*)(int64_t, CJByteArray, int32_t *))dlsym(library, "FfiRpcMessageSequenceImplWriteByteArray");
    CJByteArray (*read_array)(int64_t, int32_t *) =
        (CJByteArray (*)(int64_t, int32_t *))dlsym(library, "FfiRpcMessageSequenceImplReadByteArray");
    if (!create || !write_array || !read_array) {
        fputs("missing IPC export\n", stderr);
        return 4;
    }

    int8_t payload[5] = {0x11, 0x22, 0x33, 0x44, 0x55};
    int64_t id = create();
    if (id <= 0) {
        return 5;
    }
    int32_t write_error = -1;
    int32_t read_error = 0;  /* CJ_ReadByteArray sets errCode only on failure */
    CJByteArray input = {payload, 5};
    write_array(id, input, &write_error);
    printf("valid_write len=%u write_error=%d\n", input.len, write_error);

    CJByteArray output = read_array(id, &read_error);
    int match = (output.len == 5 && output.data != NULL &&
                 memcmp(output.data, payload, 5) == 0);
    printf("valid_readback len=%u read_error=%d content_match=%d\n",
           output.len, read_error, match);

    int64_t id2 = create();
    int32_t write_error2 = -1;
    CJByteArray empty = {NULL, 0};
    if (id2 > 0) {
        write_array(id2, empty, &write_error2);
    }
    printf("null_len0_control write_error=%d\n", write_error2);

    int ok = (write_error == 0 && read_error == 0 && match && write_error2 == 0);
    printf("regression_valid_array=%s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 6;
}
