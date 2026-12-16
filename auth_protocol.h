/* cSploit - a simple penetration testing suite
 *
 * Authentication protocol v2 (challenge-response), shared verbatim by
 * cSploitd (daemon repo) and cSploitClient (android.native repo).
 * Keep the two copies identical; ideally this moves to cSploitCommon.
 *
 * Wire flow (all messages are control messages, id == CTRL_ID):
 *   1. client -> daemon: AUTH (0), string array with exactly one string:
 *      the username (e.g. "android").  No secret, no hash.  The old
 *      two-string AUTH (username + replayable password hash) is rejected.
 *   2. daemon -> client: AUTH_CHALLENGE (16), 32 raw random nonce bytes.
 *      Single use, bound to this connection and username, 30 s expiry.
 *   3. client -> daemon: AUTH_RESPONSE (17), 32 raw bytes:
 *        HMAC-SHA256(secret,
 *                    "cSploitd-auth-v2" || 0x00 || username || 0x00 || nonce)
 *      where secret is the per-installation 32-byte secret (the 64 hex
 *      chars stored in the daemon "users" file / passed by Java).
 *   4. daemon -> client: AUTH_OK (1) or AUTH_FAIL (2), as before.
 * The secret itself and any reusable hash never cross the socket, so a
 * captured response cannot be replayed (fresh nonce per attempt).
 */
#ifndef CSPLOIT_AUTH_PROTOCOL_H
#define CSPLOIT_AUTH_PROTOCOL_H

/* Values 0..15 are enum ctrl_code in <csploit/control_messages.h>
 * (AUTH=0, AUTH_OK=1, AUTH_FAIL=2, ..., DMON_STOP=15).  New codes start
 * after them so existing codes keep their meaning. */
#define AUTH_CHALLENGE 16
#define AUTH_RESPONSE 17

#define AUTH_NONCE_LEN 32
#define AUTH_MAC_LEN 32
#define AUTH_SECRET_LEN 32
#define AUTH_SECRET_HEX_LEN 64
#define AUTH_USERNAME_MAX 32
#define AUTH_CHALLENGE_TTL_SEC 30
#define AUTH_DOMAIN "cSploitd-auth-v2"

struct auth_challenge_info {
  char auth_code;                 /* AUTH_CHALLENGE */
  unsigned char nonce[AUTH_NONCE_LEN];
};

struct auth_response_info {
  char auth_code;                 /* AUTH_RESPONSE */
  unsigned char mac[AUTH_MAC_LEN];
};

#endif
