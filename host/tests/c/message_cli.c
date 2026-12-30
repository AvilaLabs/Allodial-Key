// Lines of "<kind> <wallet> <generation> <context hex> <message hex> [<n1> [<slots> <threshold> <slot> <signers> [<old> [<seeds>]]]]" in
// (hex "-" for none); one JSON object per line out:
//   {"ctx_ok":..,"msg_ok":..,"pages":[[title, body], ...] or null (invalid or refused)}
// kind: 0 share key, 1 sign, 2 replace, 3 watch-only, 4 everyday, 5 sign-up, 6 contact, 7 swap, 8 password, 9 move,
// 10 new passkey, 11 use a passkey, 14 the key of a locked file (the message is its label), 15 other ways in (a message: none),
// 16 many contacts (the message is numbers: names, move, and for each wallet its number, generation, last, sequence, unseen)
// slots/threshold: the key set (n, m); slot: the seed asked for or replaced a password or a file: how many it is made of; signers: slots that sign, comma-separated
// ("-" for none); old: the slots whose old seed signs (or, for a share-key, whose old seed's key is shared), the same way;
// for a move the slots that sign for the old keys
// seeds: for the everyday key 9 bytes each in hex, the mark and where the seed comes from ("-": not shown)
// The message field is the challenge (16 bytes) for a sign-up and the address for a contact ("-": remove it);
// n1 is the sequence (contact, swap, move) or the number (password).
#include "common.h"

int main(void)
{
    static char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        char* f[12];
        for (int i = 0; i < 12; ++i) {
            f[i] = strtok(i ? NULL : line, " \r\n");
            if (!f[i] && i < 5) {
                abort();
            }
        }
        const unsigned long n1 = f[5] ? strtoul(f[5], NULL, 10) : 0;
        char ctx[2048], msg[2048];
        const size_t cl = strcmp(f[3], "-") ? unhex(f[3], strlen(f[3]), ctx, sizeof(ctx)) : 0;
        const size_t ml = strcmp(f[4], "-") ? unhex(f[4], strlen(f[4]), msg, sizeof(msg)) : 0;
        const unsigned long kind = strtoul(f[0], NULL, 10), wallet = strtoul(f[1], NULL, 10),
                            generation = strtoul(f[2], NULL, 10);
        uint8_t signers[AUTH_SLOTS_MAX];
        size_t signer_count = 0;
        if (f[9] && strcmp(f[9], "-")) {
            for (char* t = strtok(f[9], ","); t && signer_count < AUTH_SLOTS_MAX; t = strtok(NULL, ",")) {
                signers[signer_count++] = (uint8_t)strtoul(t, NULL, 10);
            }
        }
        uint16_t old = 0;
        if (f[10] && strcmp(f[10], "-")) {
            for (char* t = strtok(f[10], ","); t; t = strtok(NULL, ",")) {
                const unsigned long x = strtoul(t, NULL, 10);
                old |= (x >= 1 && x <= AUTH_SLOTS_MAX) ? (uint16_t)(1u << (x - 1)) : 0;
            }
        }
        uint8_t marks[AUTH_SLOTS_MAX][AUTH_MARK_LEN] = { 0 }, origins[AUTH_SLOTS_MAX] = { 0 };
        const int with_marks = f[11] && strcmp(f[11], "-");
        if (with_marks) {
            char seeds[AUTH_SLOTS_MAX * (AUTH_MARK_LEN + 1)];
            const size_t sl = unhex(f[11], strlen(f[11]), seeds, sizeof(seeds));
            for (size_t i = 0; i < sl / (AUTH_MARK_LEN + 1); ++i) {
                memcpy(marks[i], seeds + i * (AUTH_MARK_LEN + 1), AUTH_MARK_LEN);
                origins[i] = (uint8_t)seeds[i * (AUTH_MARK_LEN + 1) + AUTH_MARK_LEN];
            }
        }
        const int cok = auth_context_valid(ctx, cl), mok = auth_message_valid(msg, ml);
        auth_request_t r = { .kind = (auth_req_kind_t)kind,
            .wallet = (uint32_t)wallet,
            .generation = (uint32_t)generation,
            .context = strcmp(f[3], "-") ? ctx : NULL,
            .context_len = cl,
            .message = strcmp(f[4], "-") ? msg : NULL,
            .message_len = ml,
            .hash = (const uint8_t*)"\xde\xad\xbe\xef",
            .challenge = (const uint8_t*)msg,
            .sequence = (uint32_t)n1,
            .address = (kind == 6 && strcmp(f[4], "-")) ? msg : NULL,
            .address_len = kind == 6 ? ml : 0,
            .ways_none = kind == 15 && strcmp(f[4], "-"),
            .slots = f[6] ? (uint8_t)strtoul(f[6], NULL, 10) : 1,
            .threshold = f[7] ? (uint8_t)strtoul(f[7], NULL, 10) : 1,
            .slot = f[8] ? (uint8_t)strtoul(f[8], NULL, 10) : 1,
            .signer_count = (uint8_t)signer_count,
            .seeds = f[8] ? (uint8_t)strtoul(f[8], NULL, 10) : 1,
            .old = kind == 9 ? 0 : old,
            .old_keys = kind == 9 ? old : 0,
            .marks = with_marks ? (const uint8_t(*)[AUTH_MARK_LEN])marks : NULL,
            .origins = with_marks ? origins : NULL };
        memcpy(r.signers, signers, sizeof(r.signers));
        auth_many_wallet_t mw[3] = { { 0 } };
        auth_many_t many = { .wallet = mw };
        if (kind == 16) {
            unsigned v[2 + 3 * 5] = { 0 };
            size_t n = 0;
            msg[ml < sizeof(msg) ? ml : sizeof(msg) - 1] = '\0';
            for (char* t = msg; n < 17 && *t; ++n) {
                v[n] = (unsigned)strtoul(t, &t, 10);
            }
            many.names = (uint16_t)v[0];
            many.move = v[1] != 0;
            many.n_wallets = (uint8_t)((n - 2) / 5);
            for (size_t i = 0; i < many.n_wallets; ++i) {
                const unsigned* const x = v + 2 + 5 * i;
                mw[i] = (auth_many_wallet_t) { .wallet = x[0], .generation = x[1], .last = x[2], .sequence = x[3], .unseen = x[4] != 0 };
            }
            r.many = &many;
            r.message = NULL;
        }
        const int needs_ctx = kind <= 2 || (kind >= 5 && kind != 16), needs_msg = kind == 1 || kind == 14;
        const int counters_ok = kind < 5 || (generation <= AUTH_GENERATION_MAX && n1 <= AUTH_SEQUENCE_MAX
                                                && (kind != 5 || ml == AUTH_CHALLENGE_LEN)
                                                && (kind != 6 || !r.address || auth_address_valid(msg, ml)));
        printf("{\"ctx_ok\":%s,\"msg_ok\":%s,\"pages\":", cok ? "true" : "false", mok ? "true" : "false");
        if ((kind <= 11 || kind == 15 || kind == 16 || (kind == 14 && auth_label_valid(msg, ml))) && wallet <= AUTH_INDEX_MAX && generation <= AUTH_INDEX_MAX && counters_ok && (!needs_ctx || cok)
            && (!needs_msg || mok)) {
            check_pages(&r, 1);
        } else {
            printf("null");
        }
        printf("}\n");
    }
    return 0;
}
