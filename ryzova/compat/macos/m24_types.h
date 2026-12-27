/* SPDX-License-Identifier: GPL-3.0-only */
/* Per-launch IPC. Mach queues are shared, XPC object spaces are private. */
typedef struct Mac24 Mac24;
typedef struct Mac24Bus Mac24Bus;
typedef struct Mac24Port Mac24Port;
typedef struct Mac24Msg Mac24Msg;
typedef struct Mac24Once Mac24Once;
typedef struct Mac24Object Mac24Object;
typedef struct Mac24Entry Mac24Entry;
enum {
    M24Ports=32, M24Depth=8, M24Messages=32, M24Header=24,
    M24Task=0x103, M24Bootstrap=0x203, M24Objects=96, M24Items=16,
    M24Bytes=1024, M24Storage=M24Objects*M24Bytes, M24Key=64,
    M24Dict=2, M24Array, M24String, M24Data, M24Int, M24Uint, M24Bool,
    M24Connection, M24Error, M24Invalid
};
#define M24Global (M22_BASE+4096)
#define M24Handle UINT64_C(0x7f0000000000)
static const char *m24_globals[]={
    "_mach_task_self_", "_bootstrap_port", "__xpc_type_dictionary",
    "__xpc_type_array", "__xpc_type_string", "__xpc_type_data", "__xpc_type_int64",
    "__xpc_type_uint64", "__xpc_type_bool", "__xpc_type_connection", "__xpc_type_error",
    "__xpc_error_connection_invalid"
};
static const char *m24_names[]={
    "_mach_task_self", "_mach_reply_port", "_mach_port_allocate", "_mach_port_insert_right",
    "_mach_port_get_refs", "_mach_port_mod_refs", "_mach_port_type", "_mach_port_destroy",
    "_mach_port_deallocate", "_mach_msg", "_mach_msg_send", "_mach_msg_receive",
    "_task_get_bootstrap_port", "_bootstrap_register", "_bootstrap_look_up",
    "_xpc_retain", "_xpc_release", "_xpc_get_type", "_xpc_copy",
    "_xpc_dictionary_create", "_xpc_dictionary_create_empty", "_xpc_dictionary_get_count",
    "_xpc_dictionary_set_value", "_xpc_dictionary_get_value",
    "_xpc_dictionary_set_string", "_xpc_dictionary_get_string",
    "_xpc_dictionary_set_int64", "_xpc_dictionary_get_int64",
    "_xpc_dictionary_set_uint64", "_xpc_dictionary_get_uint64",
    "_xpc_dictionary_set_bool", "_xpc_dictionary_get_bool",
    "_xpc_dictionary_set_data", "_xpc_dictionary_get_data",
    "_xpc_dictionary_get_array", "_xpc_dictionary_get_dictionary",
    "_xpc_array_create", "_xpc_array_create_empty", "_xpc_array_append_value",
    "_xpc_array_get_count", "_xpc_array_get_value", "_xpc_array_set_value",
    "_xpc_array_get_string", "_xpc_array_set_string",
    "_xpc_array_get_int64", "_xpc_array_set_int64",
    "_xpc_array_get_uint64", "_xpc_array_set_uint64",
    "_xpc_array_get_bool", "_xpc_array_set_bool",
    "_xpc_array_get_data", "_xpc_array_set_data",
    "_xpc_string_create", "_xpc_string_get_length", "_xpc_string_get_string_ptr",
    "_xpc_data_create", "_xpc_data_get_length", "_xpc_data_get_bytes_ptr",
    "_xpc_int64_create", "_xpc_int64_get_value", "_xpc_uint64_create", "_xpc_uint64_get_value",
    "_xpc_bool_create", "_xpc_bool_get_value",
    "_xpc_connection_create_mach_service", "_xpc_connection_resume", "_xpc_connection_suspend",
    "_xpc_connection_activate", "_xpc_connection_cancel", "_xpc_connection_get_name",
    "_xpc_connection_send_message_with_reply_sync"
};

struct Mac24Msg {
    Mac24Msg *next;
    unsigned size, reply, once;
    unsigned char bytes[PgSize+8];
};
struct Mac24Port {
    unsigned name, owner, send[M23Children+1], count;
    char service[128];
    Mac24Msg *head,*tail;
};
struct Mac24Once { unsigned name, owner, port; };
struct Mac24Bus {
    Mac24Port ports[M24Ports];
    Mac24Once once[M24Ports];
    unsigned serial, live, peak, queued, high, sends, receives, dropped, lookups;
    unsigned objects, maxobj, created, reclaimed, requests, replies;
};
struct Mac24Entry {
    char key[M24Key];
    Mac24Object *value;
};
struct Mac24Object {
    unsigned kind, refs, count, serial;
    uint64_t number;
    unsigned char *bytes;
    Mac24Entry *entries;
};
struct Mac24 {
    Mac24Bus *bus;
    unsigned id, serial;
    Mac24Object objects[M24Objects];
};
