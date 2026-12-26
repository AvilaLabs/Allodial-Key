#ifndef AMALGAMATED_BUILD
#include "wire.h"

#include <ctype.h>
#include <string.h>

#include <cbor.h>
#include <esp_ota_ops.h>
#include <esp_system.h>
#include <mbedtls/sha256.h>
#include <wally_core.h>
#include <wally_crypto.h>

#include "idletimer.h"
#include "jade_assert.h"
#include "jade_wally_verify.h"
#include "keychain.h"
#include "process.h"
#include "random.h"
#include "utils/cbor_rpc.h"

// Version info reply
void build_version_info_reply(const void* ctx, CborEncoder* container);

// Flag set when main thread is busy processing a message or awaiting user menu navigation
extern uint32_t main_thread_action;

#ifdef CONFIG_BOARD_TYPE_JADE_V1_ANY
// v1.x: Use a 3s 'no activity' stale message timeout on slower HW
static const TickType_t TIMEOUT_TICKS = 3000 / portTICK_PERIOD_MS;
#else
// v2.x: Use a 2s 'no activity' stale message timeout on faster HW
static const TickType_t TIMEOUT_TICKS = 2000 / portTICK_PERIOD_MS;
#endif

// Attempt to parse a valid CBOR message from data_in.
// Returns its length if valid, 0 if invalid.
static size_t get_msg_len(cbor_msg_t* ctx, const uint8_t* const data_in, const size_t read_len)
{
    const CborError cberr = cbor_parser_init(data_in, read_len, 0, &ctx->parser, &ctx->value);
    if (cberr == CborNoError) {
        // If we can parse the value, and it may be an RPC message, return its length.
        // Note cbor_value_advance() ensures the message is valid and complete.
        CborValue tmp_value = ctx->value;
        if (cbor_value_advance(&tmp_value) == CborNoError && cbor_value_is_map(&ctx->value)) {
            return tmp_value.source.ptr - data_in;
        }
    }
    return 0;
}

// The entry that carries the checksum: the text "sum", then the head of a 4-byte string
static const uint8_t SUM_ENTRY[] = { 0x63, 's', 'u', 'm', 0x44 };
#define SUM_SIZE 4

// The double SHA-256 of a message without its checksum: its head, then the rest
static void wire_sum(const uint8_t head, const uint8_t* rest, const size_t rest_len, uint8_t* sum)
{
    uint8_t once[SHA256_LEN], twice[SHA256_LEN];
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    JADE_ZERO_VERIFY(mbedtls_sha256_starts(&sha, 0));
    JADE_ZERO_VERIFY(mbedtls_sha256_update(&sha, &head, 1));
    JADE_ZERO_VERIFY(mbedtls_sha256_update(&sha, rest, rest_len));
    JADE_ZERO_VERIFY(mbedtls_sha256_finish(&sha, once));
    mbedtls_sha256_free(&sha);
    JADE_WALLY_VERIFY(wally_sha256(once, sizeof(once), twice, sizeof(twice)));
    memcpy(sum, twice, SUM_SIZE);
}

void wire_add_sum(const uint8_t* msg, const size_t len, uint8_t* out)
{
    JADE_ASSERT(msg && len && out);
    JADE_ASSERT(msg[0] >= 0xa0 && msg[0] < 0xb7); // a map with its number of entries in its first byte
    out[0] = msg[0] + 1;
    memcpy(out + 1, SUM_ENTRY, sizeof(SUM_ENTRY));
    wire_sum(msg[0], msg + 1, len - 1, out + 1 + sizeof(SUM_ENTRY));
    memcpy(out + 1 + WIRE_SUM_LEN, msg + 1, len - 1);
}

// False for a message that carries a checksum and is not what it was made for
static bool sum_ok(const uint8_t* msg, const size_t len)
{
    if (len < 1 + WIRE_SUM_LEN || msg[0] <= 0xa0 || msg[0] > 0xb7
        || memcmp(msg + 1, SUM_ENTRY, sizeof(SUM_ENTRY))) {
        return true; // it carries none
    }
    uint8_t sum[SUM_SIZE];
    wire_sum(msg[0] - 1, msg + 1 + WIRE_SUM_LEN, len - 1 - WIRE_SUM_LEN, sum);
    return !memcmp(sum, msg + 1 + sizeof(SUM_ENTRY), SUM_SIZE);
}

static void reject_data(const cbor_msg_t* const ctx, const char* msg, size_t rejected_len)
{
    uint8_t len_str[16], out[112]; // sufficient
    JADE_LOGW("%s, length %u", msg, rejected_len);
    const int ret = snprintf((char*)len_str, sizeof(len_str), "%u", rejected_len);
    JADE_ASSERT(ret > 0 && ret < sizeof(len_str));
    jade_process_reject_message_ex(ctx, CBOR_RPC_INVALID_REQUEST, msg, len_str, ret, out, sizeof(out));
}

// Some messages we handle immediately in this task
static const char PING[] = { 'p', 'i', 'n', 'g' };
static const char REPEAT[] = { 'r', 'e', 'p', 'e', 'a', 't' };
static const char VERINFO[] = { 'g', 'e', 't', '_', 'v', 'e', 'r', 's', 'i', 'o', 'n', '_', 'i', 'n', 'f', 'o' };
#if defined(CONFIG_DEBUG_MODE) && defined(CONFIG_LIBJADE)
void process_libjade_request(const cbor_msg_t* const ctx);
#endif // CONFIG_LIBJADE

static bool handle_immediate_message(const cbor_msg_t* const ctx)
{
    JADE_ASSERT(ctx);

    size_t method_len = 0;
    const char* method = NULL;
    rpc_get_method(&ctx->value, &method, &method_len);

    if (method) {
        if (method_len == sizeof(PING) && !strncmp(method, PING, method_len)) {
            // Simple ping message
            JADE_LOGI("Ping message, replying immediately");
            uint8_t buf[64];
            const uint64_t jade_task_current_action = main_thread_action;
            jade_process_reply_to_message_result(
                ctx, buf, sizeof(buf), &jade_task_current_action, cbor_result_uint64_cb);
            return true;
        } else if (method_len == sizeof(REPEAT) && !strncmp(method, REPEAT, method_len)) {
            // The reply to the request with this id did not arrive whole: send it again.  Nothing is done twice.
            char id[MAXLEN_ID + 1] = { 0 };
            size_t written = 0;
            CborValue params;
            if (rpc_get_map("params", &ctx->value, &params)) {
                rpc_get_string("id", sizeof(id), &params, id, &written);
            }
            if (!written || !jade_process_repeat_reply(id, ctx->source)) {
                uint8_t buf[64];
                const bool repeated = false; // not answered yet, or too long ago
                jade_process_reply_to_message_result(ctx, buf, sizeof(buf), &repeated, cbor_result_boolean_cb);
            }
            return true;
        } else if (method_len == sizeof(VERINFO) && !strncmp(method, VERINFO, method_len)) {
            // Version-info message - reply immediately if it contains the 'nonblocking' flag
            CborValue params;
            bool nonblocking = false;
            if (rpc_get_map("params", &ctx->value, &params) && rpc_get_bool("nonblocking", &params, &nonblocking)
                && nonblocking) {
                JADE_LOGI("VerInfoEx message, replying immediately");
                uint8_t buf[1024];
                jade_process_reply_to_message_result(ctx, buf, sizeof(buf), &ctx->source, build_version_info_reply);
                return true;
            }
        }
#if defined(CONFIG_DEBUG_MODE) && defined(CONFIG_LIBJADE)
        else if (method_len == strlen(LIBJADE_REQUEST_METHOD) && !strncmp(method, LIBJADE_REQUEST_METHOD, method_len)) {
            process_libjade_request(ctx);
            return true;
        }
#endif
    }
    return false;
}

// Called when no data is arriving.  Bytes held longer than the timeout cannot become a message:
// the sender has sent all of its request, and some of it was damaged on the way (a UART has no
// checksum).  Reject them now, or it would wait for our reply while we wait for its bytes.
void discard_stale_data(uint8_t* full_data_in, size_t* read_ptr, const TickType_t last_processing_time)
{
    JADE_ASSERT(full_data_in);
    JADE_ASSERT(read_ptr && *read_ptr <= MAX_INPUT_MSG_SIZE);

    if (*read_ptr && xTaskGetTickCount() > last_processing_time + TIMEOUT_TICKS) {
        const cbor_msg_t ctx = { .source = full_data_in[0] };
        reject_data(&ctx, "Invalid RPC Request message", *read_ptr);
        wally_bzero(full_data_in + 1, *read_ptr);
        *read_ptr = 0;
    }
}

void handle_data(uint8_t* full_data_in, size_t* read_ptr, const size_t new_data_len, TickType_t* last_processing_time)
{
    JADE_ASSERT(full_data_in);
    JADE_ASSERT(read_ptr && *read_ptr <= MAX_INPUT_MSG_SIZE && *read_ptr + new_data_len <= MAX_INPUT_MSG_SIZE);
    JADE_ASSERT(last_processing_time);

    // Get current message processing time
    const TickType_t now = xTaskGetTickCount();
    JADE_ASSERT(now >= *last_processing_time);

    uint8_t* const data_in = full_data_in + 1;
    cbor_msg_t ctx = { .source = full_data_in[0] };

    // Buffer is stale if we had bytes already and the timeout has expired
    bool have_stale = *read_ptr && now > *last_processing_time + TIMEOUT_TICKS;
    JADE_LOGD("%u new of %u total %sbytes at tick %lu (prev %lu) from %d", new_data_len, *read_ptr + new_data_len,
        have_stale ? "stale " : "", now, *last_processing_time, ctx.source);

    while (true) {
        // Try parsing an RPC message from the buffer plus the new data
        const size_t parse_len = *read_ptr + new_data_len;
        size_t msg_len = get_msg_len(&ctx, data_in, parse_len);

        if (msg_len == 0) {
            // We could not parse a message from the buffer
            if (parse_len == MAX_INPUT_MSG_SIZE) {
                // Can't possibly be a valid message since there
                // is no more room to complete it: Reject the whole buffer
                msg_len = parse_len; // Whole buffer
                reject_data(&ctx, "Invalid RPC Request message", msg_len);
            } else if (have_stale) {
                // We have stale data - Throw it away and try any new data
                msg_len = *read_ptr; // Just the existing stale bytes
                reject_data(&ctx, "Invalid RPC Request message", msg_len);
            } else {
                // Continue to wait for more data to complete the message
                JADE_LOGD("Incomplete RPC Request of length %u - awaiting more data...", parse_len);
                *read_ptr = parse_len; // Include the new data in the buffer
                *last_processing_time = now; // New data received
                return;
            }
        } else if (!sum_ok(data_in, msg_len)) {
            // Damaged on the way, and its id may be what was damaged: reject it as bytes, without one
            const cbor_msg_t unread = { .source = ctx.source };
            reject_data(&unread, "Invalid RPC Request message", msg_len);
        } else if (!rpc_request_valid(&ctx.value)) {
            // We have a valid CBOR map, but it is not a valid RPC message:
            // reject it and try any following bytes in the buffer.
            reject_data(&ctx, "Invalid RPC Request message", msg_len);
        } else {
            // We have a valid looking RPC message in ctx.value:
            // Handle it immediately, or give it to the main task queue to handle
            if (handle_immediate_message(&ctx) || jade_process_push_in_message(full_data_in, msg_len + 1)) {
                const bool is_ui = false; // Not UI activity
                idletimer_register_activity(is_ui); // Message handled
            } else {
                // Rejected by the main task queue: only happens if too large
                reject_data(&ctx, "Input message too large", msg_len);
            }
        }

        if (msg_len == parse_len) {
            // We have consumed all the provided data
            wally_bzero(data_in, parse_len);
            *read_ptr = 0; // Discard entire buffer contents
            *last_processing_time = now; // Update caller's 'last processing time'
            return;
        }

        // We have unprocessed data left in the buffer:
        // Move it to the start of the buffer and loop to process it
        const size_t remaining_len = parse_len - msg_len;
        memmove(data_in, data_in + msg_len, remaining_len);
        wally_bzero(data_in + remaining_len, msg_len);
        *read_ptr -= msg_len;
        have_stale = false;
    }
}
#endif // AMALGAMATED_BUILD
