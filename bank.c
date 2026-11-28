#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

#define MAX_ACCOUNTS 1000
#define MAX_TRANSACTIONS 100000
#define NAME_LENGTH 100
#define PRODUCT_LENGTH 24
#define ROUTING_LENGTH 16
#define STATUS_LENGTH 12
#define PIN_SALT_LENGTH 16
#define PIN_HASH_LENGTH 32
#define PBKDF2_ITERATIONS UINT32_C(100000)
#define TIMESTAMP_LENGTH 21
#define REFERENCE_LENGTH 24
#define NOTE_LENGTH 120
#define REASON_LENGTH 100
#define MIN_CENTS INT64_C(100)
#define OPENING_MIN_CENTS INT64_C(2500)
#define MAX_TRANSACTION_CENTS INT64_C(1000000)
#define DAILY_WITHDRAWAL_CENTS INT64_C(500000)
#define MAX_BALANCE_CENTS INT64_C(9007199254740991)
#define DEMO_CHECKING_BALANCE INT64_C(1733333333)
#define DEMO_SAVINGS_BALANCE INT64_C(1733333333)
#define DEMO_RESERVE_BALANCE INT64_C(1733333334)
#define ACCOUNTS_FILE "accounts.dat"
#define ACCOUNTS_TEMP "accounts.dat.tmp"
#define TRANSACTIONS_FILE "transactions.log"
#define TRANSACTIONS_TEMP "transactions.log.tmp"
#define DATA_MAGIC_V1 UINT32_C(0x42414E4B)
#define DATA_MAGIC_V2 UINT32_C(0x42414E32)
#define DATA_MAGIC UINT32_C(0x42414E33)

typedef struct {
    int number;
    char name[NAME_LENGTH];
    char product[PRODUCT_LENGTH];
    char routing[ROUTING_LENGTH];
    char status[STATUS_LENGTH];
    unsigned char pin_salt[PIN_SALT_LENGTH];
    unsigned char pin_hash[PIN_HASH_LENGTH];
    int failed_pin_attempts;
    int locked;
    int closed;
    long long balance_cents;
    int is_demo;
} Account;

typedef struct {
    int id;
    int account_number;
    char reference[REFERENCE_LENGTH];
    char timestamp[TIMESTAMP_LENGTH];
    char type[PRODUCT_LENGTH];
    long long amount_cents;
    char description[NOTE_LENGTH];
    char status[STATUS_LENGTH];
    char reason[REASON_LENGTH];
    long long balance_after_cents;
} Transaction;

typedef struct {
    uint32_t magic;
    uint64_t account_count;
    uint64_t transaction_count;
} DataHeader;

static Account accounts[MAX_ACCOUNTS];
static Transaction transactions[MAX_TRANSACTIONS];
static size_t account_count;
static size_t transaction_count;
static int teller_pin_failed_attempts;

#ifdef BANK_TEST
static int test_save_call_count;
static int test_fail_save_call;
#endif

typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    unsigned char buffer[64];
    size_t buffer_length;
} Sha256Context;

static uint32_t rotate_right(uint32_t value, unsigned int bits)
{
    return (value >> bits) | (value << (32U - bits));
}

static void sha256_transform(Sha256Context *context,
                             const unsigned char block[64])
{
    static const uint32_t constants[64] = {
        UINT32_C(0x428a2f98), UINT32_C(0x71374491), UINT32_C(0xb5c0fbcf),
        UINT32_C(0xe9b5dba5), UINT32_C(0x3956c25b), UINT32_C(0x59f111f1),
        UINT32_C(0x923f82a4), UINT32_C(0xab1c5ed5), UINT32_C(0xd807aa98),
        UINT32_C(0x12835b01), UINT32_C(0x243185be), UINT32_C(0x550c7dc3),
        UINT32_C(0x72be5d74), UINT32_C(0x80deb1fe), UINT32_C(0x9bdc06a7),
        UINT32_C(0xc19bf174), UINT32_C(0xe49b69c1), UINT32_C(0xefbe4786),
        UINT32_C(0x0fc19dc6), UINT32_C(0x240ca1cc), UINT32_C(0x2de92c6f),
        UINT32_C(0x4a7484aa), UINT32_C(0x5cb0a9dc), UINT32_C(0x76f988da),
        UINT32_C(0x983e5152), UINT32_C(0xa831c66d), UINT32_C(0xb00327c8),
        UINT32_C(0xbf597fc7), UINT32_C(0xc6e00bf3), UINT32_C(0xd5a79147),
        UINT32_C(0x06ca6351), UINT32_C(0x14292967), UINT32_C(0x27b70a85),
        UINT32_C(0x2e1b2138), UINT32_C(0x4d2c6dfc), UINT32_C(0x53380d13),
        UINT32_C(0x650a7354), UINT32_C(0x766a0abb), UINT32_C(0x81c2c92e),
        UINT32_C(0x92722c85), UINT32_C(0xa2bfe8a1), UINT32_C(0xa81a664b),
        UINT32_C(0xc24b8b70), UINT32_C(0xc76c51a3), UINT32_C(0xd192e819),
        UINT32_C(0xd6990624), UINT32_C(0xf40e3585), UINT32_C(0x106aa070),
        UINT32_C(0x19a4c116), UINT32_C(0x1e376c08), UINT32_C(0x2748774c),
        UINT32_C(0x34b0bcb5), UINT32_C(0x391c0cb3), UINT32_C(0x4ed8aa4a),
        UINT32_C(0x5b9cca4f), UINT32_C(0x682e6ff3), UINT32_C(0x748f82ee),
        UINT32_C(0x78a5636f), UINT32_C(0x84c87814), UINT32_C(0x8cc70208),
        UINT32_C(0x90befffa), UINT32_C(0xa4506ceb), UINT32_C(0xbef9a3f7),
        UINT32_C(0xc67178f2)
    };
    uint32_t words[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t index;

    for (index = 0; index < 16; ++index) {
        size_t offset = index * 4;

        words[index] = ((uint32_t)block[offset] << 24) |
                       ((uint32_t)block[offset + 1] << 16) |
                       ((uint32_t)block[offset + 2] << 8) |
                       (uint32_t)block[offset + 3];
    }
    for (index = 16; index < 64; ++index) {
        uint32_t s0 = rotate_right(words[index - 15], 7) ^
                      rotate_right(words[index - 15], 18) ^
                      (words[index - 15] >> 3);
        uint32_t s1 = rotate_right(words[index - 2], 17) ^
                      rotate_right(words[index - 2], 19) ^
                      (words[index - 2] >> 10);

        words[index] = words[index - 16] + s0 + words[index - 7] + s1;
    }
    a = context->state[0];
    b = context->state[1];
    c = context->state[2];
    d = context->state[3];
    e = context->state[4];
    f = context->state[5];
    g = context->state[6];
    h = context->state[7];
    for (index = 0; index < 64; ++index) {
        uint32_t sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^
                        rotate_right(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t temporary1 = h + sum1 + choose + constants[index] + words[index];
        uint32_t sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^
                        rotate_right(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temporary2 = sum0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + temporary1;
        d = c;
        c = b;
        b = a;
        a = temporary1 + temporary2;
    }
    context->state[0] += a;
    context->state[1] += b;
    context->state[2] += c;
    context->state[3] += d;
    context->state[4] += e;
    context->state[5] += f;
    context->state[6] += g;
    context->state[7] += h;
}

static void sha256_init(Sha256Context *context)
{
    static const uint32_t initial_state[8] = {
        UINT32_C(0x6a09e667), UINT32_C(0xbb67ae85), UINT32_C(0x3c6ef372),
        UINT32_C(0xa54ff53a), UINT32_C(0x510e527f), UINT32_C(0x9b05688c),
        UINT32_C(0x1f83d9ab), UINT32_C(0x5be0cd19)
    };

    memcpy(context->state, initial_state, sizeof(initial_state));
    context->bit_count = 0;
    context->buffer_length = 0;
}

static void sha256_update(Sha256Context *context,
                          const unsigned char *data, size_t length)
{
    context->bit_count += (uint64_t)length * 8;
    while (length > 0) {
        size_t available = sizeof(context->buffer) - context->buffer_length;
        size_t amount = length < available ? length : available;

        memcpy(context->buffer + context->buffer_length, data, amount);
        context->buffer_length += amount;
        data += amount;
        length -= amount;
        if (context->buffer_length == sizeof(context->buffer)) {
            sha256_transform(context, context->buffer);
            context->buffer_length = 0;
        }
    }
}

static void sha256_final(Sha256Context *context, unsigned char digest[32])
{
    uint64_t bit_count = context->bit_count;
    unsigned char padding[64] = {0x80};
    unsigned char length_bytes[8];
    size_t padding_length = context->buffer_length < 56
        ? 56 - context->buffer_length
        : 120 - context->buffer_length;
    size_t index;

    for (index = 0; index < sizeof(length_bytes); ++index) {
        length_bytes[sizeof(length_bytes) - index - 1] =
            (unsigned char)(bit_count >> (index * 8));
    }
    sha256_update(context, padding, padding_length);
    sha256_update(context, length_bytes, sizeof(length_bytes));
    for (index = 0; index < 8; ++index) {
        digest[index * 4] = (unsigned char)(context->state[index] >> 24);
        digest[index * 4 + 1] = (unsigned char)(context->state[index] >> 16);
        digest[index * 4 + 2] = (unsigned char)(context->state[index] >> 8);
        digest[index * 4 + 3] = (unsigned char)context->state[index];
    }
}

static void hmac_sha256(const unsigned char *key, size_t key_length,
                        const unsigned char *message, size_t message_length,
                        unsigned char digest[32])
{
    unsigned char key_block[64] = {0};
    unsigned char inner_digest[32];
    unsigned char pad[64];
    Sha256Context context;
    size_t index;

    if (key_length > sizeof(key_block)) {
        sha256_init(&context);
        sha256_update(&context, key, key_length);
        sha256_final(&context, key_block);
    } else {
        memcpy(key_block, key, key_length);
    }
    for (index = 0; index < sizeof(pad); ++index) {
        pad[index] = key_block[index] ^ 0x36U;
    }
    sha256_init(&context);
    sha256_update(&context, pad, sizeof(pad));
    sha256_update(&context, message, message_length);
    sha256_final(&context, inner_digest);
    for (index = 0; index < sizeof(pad); ++index) {
        pad[index] = key_block[index] ^ 0x5cU;
    }
    sha256_init(&context);
    sha256_update(&context, pad, sizeof(pad));
    sha256_update(&context, inner_digest, sizeof(inner_digest));
    sha256_final(&context, digest);
}

static int pbkdf2_sha256(const unsigned char *password, size_t password_length,
                         const unsigned char *salt, size_t salt_length,
                         uint32_t iterations, unsigned char derived_key[32])
{
    unsigned char block[4] = {0, 0, 0, 1};
    unsigned char u[32];
    unsigned char accumulator[32];
    unsigned char message[PIN_SALT_LENGTH + sizeof(block)];
    uint32_t iteration;
    size_t index;

    if (salt_length > PIN_SALT_LENGTH || iterations == 0) {
        return 0;
    }
    memcpy(message, salt, salt_length);
    memcpy(message + salt_length, block, sizeof(block));
    hmac_sha256(password, password_length, message, salt_length + sizeof(block), u);
    memcpy(accumulator, u, sizeof(accumulator));
    for (iteration = 1; iteration < iterations; ++iteration) {
        hmac_sha256(password, password_length, u, sizeof(u), u);
        for (index = 0; index < sizeof(accumulator); ++index) {
            accumulator[index] ^= u[index];
        }
    }
    memcpy(derived_key, accumulator, sizeof(accumulator));
    return 1;
}

static int random_bytes(unsigned char *buffer, size_t length)
{
    FILE *source = fopen("/dev/urandom", "rb");
    int success;

    if (source == NULL) {
        return 0;
    }
    success = fread(buffer, 1, length, source) == length;
    if (fclose(source) != 0) {
        success = 0;
    }
    return success;
}

static int hash_pin(const char *pin, unsigned char salt[PIN_SALT_LENGTH],
                    unsigned char hash[PIN_HASH_LENGTH])
{
    if (!random_bytes(salt, PIN_SALT_LENGTH)) {
        return 0;
    }
    return pbkdf2_sha256((const unsigned char *)pin, strlen(pin), salt,
                         PIN_SALT_LENGTH, PBKDF2_ITERATIONS, hash);
}

static int pin_matches(const char *pin,
                       const unsigned char salt[PIN_SALT_LENGTH],
                       const unsigned char expected[PIN_HASH_LENGTH])
{
    unsigned char actual[PIN_HASH_LENGTH];
    unsigned char difference = 0;
    size_t index;

    if (!pbkdf2_sha256((const unsigned char *)pin, strlen(pin), salt,
                       PIN_SALT_LENGTH, PBKDF2_ITERATIONS, actual)) {
        return 0;
    }
    for (index = 0; index < sizeof(actual); ++index) {
        difference |= actual[index] ^ expected[index];
    }
    return difference == 0;
}

static int read_line(const char *prompt, char *buffer, size_t size);

static int read_secret_line(const char *prompt, char *buffer, size_t size)
{
#ifdef _WIN32
    size_t length = 0;

    printf("%s", prompt);
    for (;;) {
        int character = _getch();

        if (character == '\r' || character == '\n') {
            buffer[length] = '\0';
            putchar('\n');
            return length > 0 ? (int)length : 0;
        }
        if (character == '\b') {
            if (length > 0) {
                --length;
            }
        } else if (character >= 32 && character <= 126 && length + 1 < size) {
            buffer[length++] = (char)character;
        }
    }
#else
    struct termios original;
    struct termios hidden;
    int echo_was_available = tcgetattr(STDIN_FILENO, &original) == 0;
    int result;

    printf("%s", prompt);
    fflush(stdout);
    if (echo_was_available) {
        hidden = original;
        hidden.c_lflag &= (tcflag_t)~ECHO;
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden);
    }
    result = read_line("", buffer, size);
    if (echo_was_available) {
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &original);
    }
    putchar('\n');
    return result;
#endif
}

static int constant_time_string_compare(const char *left, const char *right)
{
    size_t left_length = strlen(left);
    size_t right_length = strlen(right);
    size_t longer = left_length > right_length ? left_length : right_length;
    size_t index;
    unsigned char difference = (unsigned char)(left_length != right_length);

    for (index = 0; index < longer; ++index) {
        unsigned char left_byte = index < left_length ? (unsigned char)left[index] : 0;
        unsigned char right_byte = index < right_length ? (unsigned char)right[index] : 0;
        difference |= left_byte ^ right_byte;
    }
    return (int)difference;
}

static int read_line(const char *prompt, char *buffer, size_t size)
{
    size_t length;

    printf("%s", prompt);
    if (fgets(buffer, (int)size, stdin) == NULL) {
        return 0;
    }
    length = strlen(buffer);
    if (length > 0 && buffer[length - 1] == '\n') {
        buffer[--length] = '\0';
    } else if (!feof(stdin)) {
        int character = getchar();

        if (character != '\n' && character != EOF) {
            while (character != '\n' && character != EOF) {
                character = getchar();
            }
            fprintf(stderr, "Input is too long. Please try again.\n");
            return -1;
        }
    }
    if (length > 0 && buffer[length - 1] == '\r') {
        buffer[length - 1] = '\0';
    }
    return 1;
}

static void trim(char *text)
{
    char *start = text;
    size_t length;

    while (*start != '\0' && isspace((unsigned char)*start)) {
        ++start;
    }
    length = strlen(start);
    while (length > 0 && isspace((unsigned char)start[length - 1])) {
        --length;
    }
    memmove(text, start, length);
    text[length] = '\0';
}

static void copy_text(char *destination, size_t size, const char *source)
{
    size_t index;

    (void)snprintf(destination, size, "%s", source);
    for (index = 0; destination[index] != '\0'; ++index) {
        if (destination[index] == '|' || destination[index] == '\n' ||
            destination[index] == '\r' || destination[index] == '\t') {
            destination[index] = ' ';
        }
    }
}

static int parse_positive_int(const char *text, int *value)
{
    char *end;
    long parsed;

    errno = 0;
    parsed = strtol(text, &end, 10);
    while (*end == ' ' || *end == '\t') {
        ++end;
    }
    if (errno != 0 || end == text || *end != '\0' || parsed <= 0 ||
        parsed > INT_MAX) {
        return 0;
    }
    *value = (int)parsed;
    return 1;
}

static int parse_amount(const char *text, long long *amount)
{
    const unsigned char *cursor = (const unsigned char *)text;
    long long dollars = 0;
    int cents = 0;
    int fraction_digits = 0;
    int saw_digit = 0;

    if (*cursor == '\0') {
        return 0;
    }
    while (*cursor >= '0' && *cursor <= '9') {
        int digit = *cursor - '0';

        saw_digit = 1;
        if (dollars > (MAX_BALANCE_CENTS / 100 - digit) / 10) {
            return 0;
        }
        dollars = dollars * 10 + digit;
        ++cursor;
    }
    if (*cursor == '.') {
        ++cursor;
        while (*cursor >= '0' && *cursor <= '9') {
            if (fraction_digits == 2) {
                return 0;
            }
            cents = cents * 10 + (*cursor - '0');
            ++fraction_digits;
            ++cursor;
        }
        if (fraction_digits == 0) {
            return 0;
        }
    }
    if (!saw_digit || *cursor != '\0') {
        return 0;
    }
    if (fraction_digits == 1) {
        cents *= 10;
    }
    if (dollars > (MAX_BALANCE_CENTS - cents) / 100) {
        return 0;
    }
    *amount = dollars * 100 + cents;
    return 1;
}

static int timestamp_now(char *buffer, size_t size)
{
    time_t now = time(NULL);
    struct tm *utc_time = gmtime(&now);

    return utc_time != NULL &&
        strftime(buffer, size, "%Y-%m-%dT%H:%M:%SZ", utc_time) != 0;
}

static void timestamp_days_ago(char *buffer, size_t size, int days)
{
    time_t value = time(NULL) - (time_t)days * 86400;
    struct tm *utc_time = gmtime(&value);

    if (utc_time == NULL ||
        strftime(buffer, size, "%Y-%m-%dT12:00:00Z", utc_time) == 0) {
        (void)snprintf(buffer, size, "2026-01-01T12:00:00Z");
    }
}

static void format_money(long long cents, char *buffer, size_t size)
{
    char digits[32];
    char grouped[48];
    size_t digit_count;
    size_t source;
    size_t target = 0;

    (void)snprintf(digits, sizeof(digits), "%lld", cents / 100);
    digit_count = strlen(digits);
    for (source = 0; source < digit_count; ++source) {
        size_t remaining = digit_count - source - 1;

        grouped[target++] = digits[source];
        if (remaining == 3 || (remaining > 3 && (remaining - 3) % 2 == 0)) {
            grouped[target++] = ',';
        }
    }
    grouped[target] = '\0';
    (void)snprintf(buffer, size, "₹%s.%02lld", grouped, cents % 100);
}

static Account *find_account(int number)
{
    size_t index;

    for (index = 0; index < account_count; ++index) {
        if (accounts[index].number == number) {
            return &accounts[index];
        }
    }
    return NULL;
}

static int refresh_demo_names(void)
{
    size_t index;
    int changed = 0;

    for (index = 0; index < account_count; ++index) {
        Account *account = &accounts[index];
        const char *name = NULL;

        if (account->is_demo != 1) {
            continue;
        }
        switch (account->number) {
        case 10010001: name = "Ram D"; break;
        case 10020002: name = "Murali K"; break;
        case 20030003: name = "Meera R"; break;
        default: break;
        }
        if (name != NULL && strcmp(account->name, name) != 0) {
            copy_text(account->name, sizeof(account->name), name);
            changed = 1;
        }
    }
    return changed;
}

static int refresh_demo_balances(void)
{
    size_t index;
    Transaction *checking_opening = NULL;
    Transaction *checking_monthly = NULL;
    Transaction *checking_utility = NULL;
    Transaction *checking_transfer = NULL;
    Transaction *savings_opening = NULL;
    Transaction *savings_transfer = NULL;
    Transaction *savings_interest = NULL;
    Transaction *savings_withdrawal = NULL;
    Transaction *reserve_funding = NULL;
    Transaction *supplier_payment = NULL;
    int demo_accounts_only = account_count == 3 && transaction_count == 10;

    for (index = 0; index < account_count; ++index) {
        if (accounts[index].is_demo != 1 ||
            accounts[index].number !=
                (index == 0 ? 10010001 : index == 1 ? 10020002 : 20030003)) {
            demo_accounts_only = 0;
        }
    }
    for (index = 0; index < transaction_count; ++index) {
        if (strncmp(transactions[index].reference, "TXN-DEMO-", 9) != 0) {
            demo_accounts_only = 0;
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-001") == 0) {
            checking_opening = &transactions[index];
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-002") == 0) {
            checking_monthly = &transactions[index];
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-003") == 0) {
            savings_opening = &transactions[index];
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-004") == 0) {
            reserve_funding = &transactions[index];
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-005") == 0) {
            checking_utility = &transactions[index];
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-006") == 0) {
            supplier_payment = &transactions[index];
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-007") == 0 &&
                   transactions[index].account_number == 10010001) {
            checking_transfer = &transactions[index];
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-007") == 0 &&
                   transactions[index].account_number == 10020002) {
            savings_transfer = &transactions[index];
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-008") == 0) {
            savings_interest = &transactions[index];
        } else if (strcmp(transactions[index].reference, "TXN-DEMO-009") == 0) {
            savings_withdrawal = &transactions[index];
        }
    }
    if (!demo_accounts_only || checking_opening == NULL ||
        checking_monthly == NULL || checking_utility == NULL ||
        checking_transfer == NULL || savings_opening == NULL ||
        savings_transfer == NULL || savings_interest == NULL ||
        savings_withdrawal == NULL || reserve_funding == NULL ||
        supplier_payment == NULL) {
        return 0;
    }

    accounts[0].balance_cents = DEMO_CHECKING_BALANCE;
    accounts[1].balance_cents = DEMO_SAVINGS_BALANCE;
    accounts[2].balance_cents = DEMO_RESERVE_BALANCE;
    checking_opening->amount_cents = DEMO_CHECKING_BALANCE - INT64_C(65000);
    checking_opening->balance_after_cents = checking_opening->amount_cents;
    checking_monthly->balance_after_cents =
        checking_opening->balance_after_cents + checking_monthly->amount_cents;
    checking_utility->balance_after_cents =
        checking_monthly->balance_after_cents - checking_utility->amount_cents;
    checking_transfer->balance_after_cents = DEMO_CHECKING_BALANCE;
    savings_opening->amount_cents = DEMO_SAVINGS_BALANCE;
    savings_opening->balance_after_cents = DEMO_SAVINGS_BALANCE;
    savings_transfer->balance_after_cents =
        DEMO_SAVINGS_BALANCE + savings_transfer->amount_cents;
    savings_interest->balance_after_cents =
        savings_transfer->balance_after_cents + savings_interest->amount_cents;
    savings_withdrawal->balance_after_cents = DEMO_SAVINGS_BALANCE;
    reserve_funding->amount_cents = DEMO_RESERVE_BALANCE + supplier_payment->amount_cents;
    reserve_funding->balance_after_cents = reserve_funding->amount_cents;
    supplier_payment->balance_after_cents = DEMO_RESERVE_BALANCE;
    return 1;
}

static int next_id(void)
{
    int maximum = 0;
    size_t index;

    for (index = 0; index < transaction_count; ++index) {
        if (transactions[index].id > maximum) {
            maximum = transactions[index].id;
        }
    }
    return maximum == INT_MAX ? 0 : maximum + 1;
}

static void make_reference(int id, char *buffer, size_t size)
{
    (void)snprintf(buffer, size, "TXN-%06d", id);
}

static int write_transactions(FILE *file)
{
    size_t index;

    for (index = 0; index < transaction_count; ++index) {
        const Transaction *transaction = &transactions[index];

        if (fprintf(file, "%s|%s|%d|%s|%lld|%s|%s|%s|%lld\n",
                    transaction->reference, transaction->timestamp,
                    transaction->account_number, transaction->type,
                    transaction->amount_cents, transaction->description,
                    transaction->status, transaction->reason,
                    transaction->balance_after_cents) < 0) {
            return 0;
        }
    }
    return 1;
}

/* Protect these unencrypted data files with OS/filesystem encryption at rest. */
static int save_data(void)
{
#ifdef BANK_TEST
    ++test_save_call_count;
    if (test_fail_save_call == test_save_call_count) {
        return 0;
    }
#endif
    FILE *account_file = fopen(ACCOUNTS_TEMP, "wb");
    FILE *transaction_file = NULL;
    DataHeader header = {
        DATA_MAGIC,
        (uint64_t)account_count,
        (uint64_t)transaction_count
    };
    int success = 1;

    if (account_file == NULL) {
        fprintf(stderr, "Could not open %s: %s\n", ACCOUNTS_TEMP, strerror(errno));
        return 0;
    }
    if (fwrite(&header, sizeof(header), 1, account_file) != 1 ||
        (account_count > 0 &&
         fwrite(accounts, sizeof(accounts[0]), account_count, account_file) !=
             account_count)) {
        fprintf(stderr, "Could not write account records.\n");
        success = 0;
    }
    if (fclose(account_file) != 0) {
        fprintf(stderr, "Could not close %s: %s\n", ACCOUNTS_TEMP, strerror(errno));
        success = 0;
    }

    transaction_file = fopen(TRANSACTIONS_TEMP, "w");
    if (transaction_file == NULL) {
        fprintf(stderr, "Could not open %s: %s\n", TRANSACTIONS_TEMP,
                strerror(errno));
        success = 0;
    } else {
        if (!write_transactions(transaction_file)) {
            fprintf(stderr, "Could not write transaction log.\n");
            success = 0;
        }
        if (fclose(transaction_file) != 0) {
            fprintf(stderr, "Could not close %s: %s\n", TRANSACTIONS_TEMP,
                    strerror(errno));
            success = 0;
        }
    }
    if (success && rename(ACCOUNTS_TEMP, ACCOUNTS_FILE) != 0) {
        fprintf(stderr, "Could not save %s: %s\n", ACCOUNTS_FILE, strerror(errno));
        success = 0;
    }
    if (success && rename(TRANSACTIONS_TEMP, TRANSACTIONS_FILE) != 0) {
        fprintf(stderr, "Could not save %s: %s\n", TRANSACTIONS_FILE,
                strerror(errno));
        success = 0;
    }
    if (!success) {
        (void)remove(ACCOUNTS_TEMP);
        (void)remove(TRANSACTIONS_TEMP);
    }
    return success;
}

static int load_transactions(void)
{
    FILE *file = fopen(TRANSACTIONS_FILE, "r");
    char line[512];

    if (file == NULL) {
        return errno == ENOENT;
    }
    while (fgets(line, sizeof(line), file) != NULL) {
        Transaction transaction;
        char *fields[9];
        char *cursor = line;
        char *separator;
        char *end;
        long long values[3];
        size_t field;

        if (transaction_count >= MAX_TRANSACTIONS) {
            fprintf(stderr, "%s exceeds the transaction limit.\n",
                    TRANSACTIONS_FILE);
            (void)fclose(file);
            return 0;
        }
        memset(&transaction, 0, sizeof(transaction));
        for (field = 0; field < 9; ++field) {
            fields[field] = cursor;
            separator = strchr(cursor, '|');
            if (field < 8) {
                if (separator == NULL) {
                    break;
                }
                *separator = '\0';
                cursor = separator + 1;
            } else if (separator != NULL) {
                break;
            }
        }
        if (field != 9) {
            fprintf(stderr, "%s contains an invalid transaction.\n",
                    TRANSACTIONS_FILE);
            (void)fclose(file);
            return 0;
        }
        fields[8][strcspn(fields[8], "\r\n")] = '\0';
        errno = 0;
        values[0] = strtoll(fields[2], &end, 10);
        if (errno != 0 || end == fields[2] || *end != '\0') {
            goto invalid_transaction;
        }
        errno = 0;
        values[1] = strtoll(fields[4], &end, 10);
        if (errno != 0 || end == fields[4] || *end != '\0') {
            goto invalid_transaction;
        }
        errno = 0;
        values[2] = strtoll(fields[8], &end, 10);
        if (errno != 0 || end == fields[8] || *end != '\0') {
            goto invalid_transaction;
        }
        if (fields[0][0] == '\0' || fields[1][0] == '\0' ||
            fields[3][0] == '\0' || fields[6][0] == '\0' ||
            strlen(fields[0]) >= sizeof(transaction.reference) ||
            strlen(fields[1]) >= sizeof(transaction.timestamp) ||
            strlen(fields[3]) >= sizeof(transaction.type) ||
            strlen(fields[5]) >= sizeof(transaction.description) ||
            strlen(fields[6]) >= sizeof(transaction.status) ||
            strlen(fields[7]) >= sizeof(transaction.reason) ||
            (strcmp(fields[6], "COMPLETED") != 0 &&
             strcmp(fields[6], "DECLINED") != 0) ||
            values[0] <= 0 || values[0] > INT_MAX ||
            values[1] < 0 || values[1] > MAX_BALANCE_CENTS ||
            values[2] < 0 || values[2] > MAX_BALANCE_CENTS) {
            goto invalid_transaction;
        }
        (void)snprintf(transaction.reference, sizeof(transaction.reference),
                       "%s", fields[0]);
        (void)snprintf(transaction.timestamp, sizeof(transaction.timestamp),
                       "%s", fields[1]);
        transaction.account_number = (int)values[0];
        (void)snprintf(transaction.type, sizeof(transaction.type), "%s", fields[3]);
        transaction.amount_cents = values[1];
        (void)snprintf(transaction.description, sizeof(transaction.description),
                       "%s", fields[5]);
        (void)snprintf(transaction.status, sizeof(transaction.status), "%s", fields[6]);
        (void)snprintf(transaction.reason, sizeof(transaction.reason), "%s", fields[7]);
        transaction.balance_after_cents = values[2];
        transaction.id = (int)transaction_count + 1;
        transactions[transaction_count++] = transaction;
        continue;

invalid_transaction:
        fprintf(stderr, "%s contains an invalid transaction.\n",
                TRANSACTIONS_FILE);
        (void)fclose(file);
        return 0;
    }
    if (ferror(file)) {
        fprintf(stderr, "Could not read %s.\n", TRANSACTIONS_FILE);
        (void)fclose(file);
        return 0;
    }
    return fclose(file) == 0;
}

static int load_data(void)
{
    FILE *file = fopen(ACCOUNTS_FILE, "rb");
    DataHeader header;
    size_t index;
    int demo_data_changed;

    if (file == NULL) {
        if (errno == ENOENT) {
            return load_transactions();
        }
        fprintf(stderr, "Could not open %s: %s\n", ACCOUNTS_FILE, strerror(errno));
        return 0;
    }
    if (fread(&header, sizeof(header), 1, file) != 1) {
        fprintf(stderr, "%s is invalid or corrupted.\n", ACCOUNTS_FILE);
        (void)fclose(file);
        return 0;
    }
    if (header.magic == DATA_MAGIC_V1 || header.magic == DATA_MAGIC_V2) {
        fprintf(stderr, "%s uses the previous account format. Back up and remove "
                        "%s and %s to initialize a fresh demo workspace.\n",
                ACCOUNTS_FILE, ACCOUNTS_FILE, TRANSACTIONS_FILE);
        (void)fclose(file);
        return 0;
    }
    if (header.magic != DATA_MAGIC ||
        header.account_count > MAX_ACCOUNTS ||
        header.transaction_count > MAX_TRANSACTIONS) {
        fprintf(stderr, "%s is invalid or corrupted.\n", ACCOUNTS_FILE);
        (void)fclose(file);
        return 0;
    }
    account_count = (size_t)header.account_count;
    if (fread(accounts, sizeof(accounts[0]), account_count, file) != account_count) {
        fprintf(stderr, "%s contains incomplete account records.\n", ACCOUNTS_FILE);
        (void)fclose(file);
        return 0;
    }
    if (fgetc(file) != EOF || ferror(file)) {
        fprintf(stderr, "%s contains unexpected trailing data.\n", ACCOUNTS_FILE);
        (void)fclose(file);
        return 0;
    }
    if (fclose(file) != 0) {
        fprintf(stderr, "Could not close %s.\n", ACCOUNTS_FILE);
        return 0;
    }
    for (index = 0; index < account_count; ++index) {
        Account *account = &accounts[index];

        if (account->number <= 0 || account->balance_cents < 0 ||
            account->balance_cents > MAX_BALANCE_CENTS ||
            account->failed_pin_attempts < 0 ||
            account->failed_pin_attempts > 3 ||
            (account->is_demo != 0 && account->is_demo != 1) ||
            memchr(account->name, '\0', sizeof(account->name)) == NULL) {
            fprintf(stderr, "%s contains an invalid account record.\n",
                    ACCOUNTS_FILE);
            return 0;
        }
    }
    if (!load_transactions()) {
        return 0;
    }
    if (transaction_count != (size_t)header.transaction_count) {
        fprintf(stderr, "%s and %s do not match.\n",
                ACCOUNTS_FILE, TRANSACTIONS_FILE);
        return 0;
    }
    demo_data_changed = refresh_demo_names();
    if (refresh_demo_balances()) {
        demo_data_changed = 1;
    }
    if (demo_data_changed) {
        if (save_data()) {
            return 1;
        }
        fprintf(stderr, "Could not save updated demo workspace records.\n");
        return 0;
    }
    return 1;
}

static int add_transaction(int account_number, const char *reference,
                           const char *type, long long amount_cents,
                           const char *description, const char *status,
                           const char *reason, long long balance_after_cents,
                           const char *timestamp)
{
    Transaction *transaction;
    int id;

    if (transaction_count >= MAX_TRANSACTIONS) {
        fprintf(stderr, "The transaction log is full.\n");
        return 0;
    }
    id = next_id();
    if (id == 0) {
        fprintf(stderr, "No more transaction IDs are available.\n");
        return 0;
    }
    transaction = &transactions[transaction_count];
    memset(transaction, 0, sizeof(*transaction));
    transaction->id = id;
    transaction->account_number = account_number;
    make_reference(id, transaction->reference, sizeof(transaction->reference));
    if (reference != NULL) {
        copy_text(transaction->reference, sizeof(transaction->reference), reference);
    }
    if (timestamp != NULL) {
        copy_text(transaction->timestamp, sizeof(transaction->timestamp), timestamp);
    } else if (!timestamp_now(transaction->timestamp, sizeof(transaction->timestamp))) {
        fprintf(stderr, "Could not read the current time.\n");
        return 0;
    }
    copy_text(transaction->type, sizeof(transaction->type), type);
    transaction->amount_cents = amount_cents;
    copy_text(transaction->description, sizeof(transaction->description),
              description);
    copy_text(transaction->status, sizeof(transaction->status), status);
    copy_text(transaction->reason, sizeof(transaction->reason), reason);
    transaction->balance_after_cents = balance_after_cents;
    ++transaction_count;
    return 1;
}

static int add_ledger_row(int account_number, const char *reference,
                          const char *type, long long amount_cents,
                          const char *description, const char *status,
                          const char *reason, long long balance_after_cents)
{
    return add_transaction(account_number, reference, type, amount_cents,
                           description, status, reason, balance_after_cents,
                           NULL);
}

static int record_decline(Account *account, const char *type,
                          long long amount_cents, const char *description,
                          const char *reason)
{
    size_t original_count = transaction_count;

    if (!add_ledger_row(account->number, NULL, type, amount_cents, description,
                        "DECLINED", reason, account->balance_cents)) {
        return 0;
    }
    if (!save_data()) {
        transaction_count = original_count;
        return 0;
    }
    printf("Declined: %s\n", reason);
    return 1;
}

static int verify_pin(Account *account, const char *action)
{
    char entered[32];
    Account original = *account;
    size_t original_count = transaction_count;
    int result;
    char reason[REASON_LENGTH];

    if (account->locked) {
        (void)snprintf(reason, sizeof(reason), "Account locked after 3 failed PIN attempts");
        return record_decline(account, action, 0, "PIN verification", reason) ? 0 : -1;
    }
    result = read_secret_line("4-digit PIN: ", entered, sizeof(entered));
    if (result <= 0) {
        return 0;
    }
    if (strlen(entered) != 4 || strspn(entered, "0123456789") != 4 ||
        !pin_matches(entered, account->pin_salt, account->pin_hash)) {
        ++account->failed_pin_attempts;
        if (account->failed_pin_attempts >= 3) {
            account->locked = 1;
            (void)snprintf(reason, sizeof(reason), "Invalid PIN; account locked after 3 failed attempts");
        } else {
            (void)snprintf(reason, sizeof(reason), "Invalid PIN (%d of 3 attempts)",
                           account->failed_pin_attempts);
        }
        if (!add_ledger_row(account->number, NULL, action, 0, "PIN verification",
                            "DECLINED", reason, account->balance_cents) ||
            !save_data()) {
            *account = original;
            transaction_count = original_count;
            return -1;
        }
        fprintf(stderr, "%s\n", reason);
        return 0;
    }
    account->failed_pin_attempts = 0;
    if (!save_data()) {
        *account = original;
        return -1;
    }
    return 1;
}

static int prompt_account(const char *prompt, Account **account)
{
    char input[64];
    int number;
    int result = read_line(prompt, input, sizeof(input));

    if (result <= 0) {
        return 0;
    }
    if (!parse_positive_int(input, &number)) {
        fprintf(stderr, "Enter a valid positive account number.\n");
        return 0;
    }
    *account = find_account(number);
    if (*account == NULL || (*account)->closed) {
        fprintf(stderr, "Account %d was not found or is closed.\n", number);
        return 0;
    }
    return 1;
}

static int prompt_amount(long long *amount)
{
    char input[128];
    int result = read_line("Amount: ₹", input, sizeof(input));

    if (result <= 0) {
        return result;
    }
    if (!parse_amount(input, amount)) {
        fprintf(stderr, "Enter a valid positive amount with at most two decimals.\n");
        *amount = 0;
        return -1;
    }
    return 1;
}

static long long withdrawn_today(int account_number)
{
    char today[11];
    size_t index;
    long long total = 0;
    time_t now = time(NULL);
    struct tm *utc_time = gmtime(&now);

    if (utc_time == NULL || strftime(today, sizeof(today), "%Y-%m-%d", utc_time) == 0) {
        return DAILY_WITHDRAWAL_CENTS;
    }
    for (index = 0; index < transaction_count; ++index) {
        const Transaction *transaction = &transactions[index];

        if (transaction->account_number == account_number &&
            strcmp(transaction->status, "COMPLETED") == 0 &&
            (strcmp(transaction->type, "WITHDRAWAL") == 0 ||
             strcmp(transaction->type, "TRANSFER_OUT") == 0) &&
            strncmp(transaction->timestamp, today, 10) == 0) {
            if (transaction->amount_cents > LLONG_MAX - total) {
                return DAILY_WITHDRAWAL_CENTS;
            }
            total += transaction->amount_cents;
        }
    }
    return total;
}

static int validate_transaction(long long amount, Account *account,
                                const char *type, int withdrawal,
                                const char *description)
{
    char reason[REASON_LENGTH];

    if (amount < MIN_CENTS) {
        (void)snprintf(reason, sizeof(reason), "Minimum transaction is ₹1.00");
    } else if (amount > MAX_TRANSACTION_CENTS) {
        (void)snprintf(reason, sizeof(reason), "Maximum transaction is ₹10,000.00");
    } else if (withdrawal && strcmp(account->status, "FROZEN") == 0) {
        (void)snprintf(reason, sizeof(reason), "Account is frozen");
    } else if (withdrawal && amount > account->balance_cents) {
        (void)snprintf(reason, sizeof(reason), "Insufficient available balance");
    } else if (withdrawal &&
               amount > DAILY_WITHDRAWAL_CENTS - withdrawn_today(account->number)) {
        (void)snprintf(reason, sizeof(reason), "Daily withdrawal limit of ₹5,000.00 exceeded");
    } else if (!withdrawal && amount > MAX_BALANCE_CENTS - account->balance_cents) {
        (void)snprintf(reason, sizeof(reason), "Maximum supported balance exceeded");
    } else {
        return 1;
    }
    (void)record_decline(account, type, amount, description, reason);
    return 0;
}

static void deposit(void)
{
    Account *account;
    long long amount;
    char note[NOTE_LENGTH] = "";
    Account original;
    size_t original_count;
    int amount_result;

    if (!prompt_account("Account number: ", &account)) {
        return;
    }
    amount_result = prompt_amount(&amount);
    if (amount_result == 0) {
        return;
    }
    if (amount_result < 0) {
        (void)record_decline(account, "DEPOSIT", 0, "Invalid amount",
                             "Invalid amount format");
        return;
    }
    if (read_line("Note (optional): ", note, sizeof(note)) <= 0) {
        return;
    }
    trim(note);
    if (!validate_transaction(amount, account, "DEPOSIT", 0, note)) {
        return;
    }
    original = *account;
    original_count = transaction_count;
    account->balance_cents += amount;
    if (!add_ledger_row(account->number, NULL, "DEPOSIT", amount, note,
                        "COMPLETED", "", account->balance_cents) ||
        !save_data()) {
        *account = original;
        transaction_count = original_count;
        return;
    }
    puts("Deposit completed.");
}

static void withdraw(void)
{
    Account *account;
    long long amount;
    char note[NOTE_LENGTH] = "";
    Account original;
    size_t original_count;
    int auth;
    int amount_result;

    if (!prompt_account("Account number: ", &account)) {
        return;
    }
    amount_result = prompt_amount(&amount);
    if (amount_result == 0) {
        return;
    }
    if (amount_result < 0) {
        (void)record_decline(account, "WITHDRAWAL", 0, "Invalid amount",
                             "Invalid amount format");
        return;
    }
    if (read_line("Note (optional): ", note, sizeof(note)) <= 0) {
        return;
    }
    trim(note);
    auth = verify_pin(account, "WITHDRAWAL");
    if (auth <= 0) {
        return;
    }
    if (!validate_transaction(amount, account, "WITHDRAWAL", 1, note)) {
        return;
    }
    original = *account;
    original_count = transaction_count;
    account->balance_cents -= amount;
    if (!add_ledger_row(account->number, NULL, "WITHDRAWAL", amount, note,
                        "COMPLETED", "", account->balance_cents) ||
        !save_data()) {
        *account = original;
        transaction_count = original_count;
        return;
    }
    puts("Withdrawal completed.");
}

static void transfer(void)
{
    Account *sender;
    Account *receiver;
    char input[64];
    char note[NOTE_LENGTH] = "";
    char reference[REFERENCE_LENGTH];
    long long amount;
    int receiver_number;
    int auth;
    int amount_result;
    size_t original_count;
    Account sender_original;
    Account receiver_original;

    if (!prompt_account("From account number: ", &sender) ||
        !prompt_account("To account number: ", &receiver)) {
        return;
    }
    amount_result = prompt_amount(&amount);
    if (amount_result == 0) {
        return;
    }
    if (amount_result < 0) {
        (void)record_decline(sender, "TRANSFER_OUT", 0, "Invalid amount",
                             "Invalid amount format");
        return;
    }
    if (read_line("Note (optional): ", note, sizeof(note)) <= 0) {
        return;
    }
    trim(note);
    auth = verify_pin(sender, "TRANSFER_OUT");
    if (auth <= 0) {
        return;
    }
    if (sender->number == receiver->number) {
        (void)record_decline(sender, "TRANSFER_OUT", amount, note,
                             "Source and destination must differ");
        return;
    }
    if (strcmp(receiver->status, "FROZEN") == 0) {
        (void)record_decline(sender, "TRANSFER_OUT", amount, note,
                             "Destination account is frozen");
        return;
    }
    if (!validate_transaction(amount, sender, "TRANSFER_OUT", 1, note)) {
        return;
    }
    if (amount > MAX_BALANCE_CENTS - receiver->balance_cents) {
        (void)record_decline(sender, "TRANSFER_OUT", amount, note,
                             "Destination maximum supported balance exceeded");
        return;
    }
    if (transaction_count > MAX_TRANSACTIONS - 2) {
        fprintf(stderr, "The transaction log is full.\n");
        return;
    }
    if (next_id() == 0 || next_id() == INT_MAX) {
        fprintf(stderr, "No more transaction IDs are available.\n");
        return;
    }
    receiver_number = receiver->number;
    sender_original = *sender;
    receiver_original = *receiver;
    original_count = transaction_count;
    make_reference(next_id(), reference, sizeof(reference));
    sender->balance_cents -= amount;
    receiver->balance_cents += amount;
    (void)snprintf(input, sizeof(input), "Transfer to %d", receiver_number);
    if (!add_ledger_row(sender->number, reference, "TRANSFER_OUT", amount,
                        input, "COMPLETED", "", sender->balance_cents)) {
        *sender = sender_original;
        *receiver = receiver_original;
        transaction_count = original_count;
        return;
    }
    (void)snprintf(input, sizeof(input), "Transfer from %d", sender->number);
    if (!add_ledger_row(receiver->number, reference, "TRANSFER_IN", amount,
                        input, "COMPLETED", "", receiver->balance_cents) ||
        !save_data()) {
        *sender = sender_original;
        *receiver = receiver_original;
        transaction_count = original_count;
        return;
    }
    printf("Transfer completed. Reference: %s\n", reference);
}

static void check_balance(void)
{
    Account *account;
    char balance[64];

    if (!prompt_account("Account number: ", &account)) {
        return;
    }
    if (verify_pin(account, "BALANCE_INQUIRY") <= 0) {
        return;
    }
    format_money(account->balance_cents, balance, sizeof(balance));
    printf("Account %d (%s, %s): %s | %s\n", account->number, account->name,
           account->status, balance, account->routing);
}

static void change_status(void)
{
    Account *account;
    Account original;
    const char *type;
    const char *new_status;
    int auth;
    size_t original_count;

    if (!prompt_account("Account number: ", &account)) {
        return;
    }
    if (account->locked) {
        (void)record_decline(account, "ACCOUNT_STATUS", 0, "Status change",
                             "Account locked after 3 failed PIN attempts");
        return;
    }
    auth = verify_pin(account, "ACCOUNT_STATUS");
    if (auth <= 0) {
        return;
    }
    original = *account;
    original_count = transaction_count;
    if (strcmp(account->status, "ACTIVE") == 0) {
        (void)snprintf(account->status, sizeof(account->status), "FROZEN");
        type = "ACCOUNT_FROZEN";
        new_status = "frozen";
    } else {
        (void)snprintf(account->status, sizeof(account->status), "ACTIVE");
        type = "ACCOUNT_UNFROZEN";
        new_status = "active";
    }
    if (!add_ledger_row(account->number, NULL, type, 0, "Account status change",
                        "COMPLETED", "", account->balance_cents) ||
        !save_data()) {
        *account = original;
        transaction_count = original_count;
        return;
    }
    printf("Account %d is now %s.\n", account->number, new_status);
}

static void close_account(void)
{
    Account *account;
    Account original;
    size_t original_count;

    if (!prompt_account("Account number: ", &account)) {
        return;
    }
    if (verify_pin(account, "ACCOUNT_CLOSED") <= 0) {
        return;
    }
    if (account->balance_cents != 0) {
        (void)record_decline(account, "ACCOUNT_CLOSED", 0, "Account closure",
                             "Account must have a zero balance");
        return;
    }
    original = *account;
    original_count = transaction_count;
    account->closed = 1;
    (void)snprintf(account->status, sizeof(account->status), "CLOSED");
    if (!add_ledger_row(account->number, NULL, "ACCOUNT_CLOSED", 0,
                        "Account closed", "COMPLETED", "", 0) ||
        !save_data()) {
        *account = original;
        transaction_count = original_count;
        return;
    }
    printf("Account %d closed.\n", account->number);
}

static int next_new_account_number(void)
{
    int number = 10000000;
    size_t index;

    for (;;) {
        int exists = 0;

        for (index = 0; index < account_count; ++index) {
            if (accounts[index].number == number) {
                exists = 1;
                break;
            }
        }
        if (!exists) {
            return number;
        }
        if (number == INT_MAX) {
            return 0;
        }
        ++number;
    }
}

static int valid_kyc_reference(const char *reference)
{
    size_t length = strlen(reference);
    size_t index;

    if (length < 8 || length > 20 || strncmp(reference, "KYC-", 4) != 0) {
        return 0;
    }
    for (index = 4; index < length; ++index) {
        if (!isalnum((unsigned char)reference[index])) {
            return 0;
        }
    }
    return 1;
}

static int record_opening_decline(int account_number, const char *reason)
{
    size_t original_count = transaction_count;

    if (!add_ledger_row(account_number, NULL, "ACCOUNT_OPENING", 0,
                        "Unverified account opening", "DECLINED", reason, 0) ||
        !save_data()) {
        transaction_count = original_count;
        fprintf(stderr, "Account opening rejection could not be saved.\n");
        return 0;
    }
    return 1;
}

static void create_account(void)
{
    const char *teller_pin_setting = getenv("FINOVA_TELLER_PIN");
    char name[NAME_LENGTH];
    char product[PRODUCT_LENGTH];
    char pin[32];
    char pin_confirmation[32];
    char teller_pin[32];
    char kyc_reference[NOTE_LENGTH];
    char confirmation[16];
    char description[NOTE_LENGTH];
    long long opening_balance;
    int choice;
    int result;
    int number;
    int attempt;
    Account account;
    size_t original_count = transaction_count;

    if (teller_pin_setting == NULL || teller_pin_setting[0] == '\0') {
        fprintf(stderr, "Account opening disabled: FINOVA_TELLER_PIN is not set.\n");
        return;
    }
    if (account_count >= MAX_ACCOUNTS) {
        fprintf(stderr, "The account list is full.\n");
        return;
    }
    if (transaction_count >= MAX_TRANSACTIONS) {
        fprintf(stderr, "The transaction log is full.\n");
        return;
    }
    result = read_line("Account holder name: ", name, sizeof(name));
    if (result <= 0) {
        return;
    }
    trim(name);
    if (name[0] == '\0') {
        fprintf(stderr, "Account holder name cannot be empty.\n");
        return;
    }
    result = read_line("1. Savings  2. Checking\nAccount type: ", product,
                       sizeof(product));
    if (result <= 0 || !parse_positive_int(product, &choice) ||
        (choice != 1 && choice != 2)) {
        fprintf(stderr, "Choose Savings or Checking.\n");
        return;
    }
    (void)snprintf(product, sizeof(product), "%s",
                   choice == 1 ? "Savings" : "Checking");

    number = next_new_account_number();
    if (number == 0) {
        fprintf(stderr, "No account numbers remain.\n");
        return;
    }
    if (teller_pin_failed_attempts >= 3) {
        fprintf(stderr, "Teller authorization is rejected after 3 failures until the program restarts.\n");
        return;
    }
    for (attempt = 1; attempt <= 3; ++attempt) {
        result = read_secret_line("Teller / sandbox operator PIN: ", teller_pin,
                                  sizeof(teller_pin));
        if (result <= 0) {
            return;
        }
        if (constant_time_string_compare(teller_pin, teller_pin_setting) == 0) {
            teller_pin_failed_attempts = 0;
            break;
        }
        ++teller_pin_failed_attempts;
        fprintf(stderr, "Incorrect teller PIN (%d of 3 attempts).\n", teller_pin_failed_attempts);
        if (!record_opening_decline(number, "Invalid teller authorization PIN")) {
            return;
        }
    }
    if (teller_pin_failed_attempts >= 3) {
        fprintf(stderr, "Account opening rejected after 3 teller PIN failures.\n");
        return;
    }

    result = read_line("Verification / ID reference (e.g. KYC-1234): ",
                       kyc_reference, sizeof(kyc_reference));
    if (result <= 0) {
        return;
    }
    trim(kyc_reference);
    if (!valid_kyc_reference(kyc_reference)) {
        (void)record_opening_decline(number, "Invalid or missing KYC reference");
        fprintf(stderr, "Account opening rejected: enter a reference such as KYC-1234.\n");
        return;
    }
    result = read_line("Confirm applicant verification is complete (yes/no): ",
                       confirmation, sizeof(confirmation));
    if (result <= 0) {
        return;
    }
    for (attempt = 0; confirmation[attempt] != '\0'; ++attempt) {
        confirmation[attempt] = (char)toupper((unsigned char)confirmation[attempt]);
    }
    if (strcmp(confirmation, "YES") != 0) {
        (void)record_opening_decline(number, "Applicant verification was not confirmed");
        fprintf(stderr, "Account opening rejected: verification confirmation is required.\n");
        return;
    }

    result = read_secret_line("4-digit security PIN: ", pin, sizeof(pin));
    if (result <= 0) {
        return;
    }
    if (strlen(pin) != 4 || strspn(pin, "0123456789") != 4) {
        (void)record_opening_decline(number, "New account PIN must be exactly four digits");
        fprintf(stderr, "Account opening rejected: PIN must contain exactly four digits.\n");
        return;
    }
    result = read_secret_line("Confirm 4-digit security PIN: ", pin_confirmation,
                              sizeof(pin_confirmation));
    if (result <= 0) {
        return;
    }
    if (strcmp(pin, pin_confirmation) != 0) {
        (void)record_opening_decline(number, "New account PIN confirmation did not match");
        fprintf(stderr, "Account opening rejected: PIN entries do not match.\n");
        return;
    }
    if (prompt_amount(&opening_balance) <= 0) {
        return;
    }
    if (opening_balance < OPENING_MIN_CENTS ||
        opening_balance > MAX_TRANSACTION_CENTS) {
        (void)record_opening_decline(number, "Opening deposit outside permitted range");
        fprintf(stderr, "Opening deposit must be between ₹25.00 and ₹10,000.00.\n");
        return;
    }
    memset(&account, 0, sizeof(account));
    account.number = number;
    copy_text(account.name, sizeof(account.name), name);
    copy_text(account.product, sizeof(account.product), product);
    (void)snprintf(account.routing, sizeof(account.routing), "HARB%07d", number % 10000000);
    (void)snprintf(account.status, sizeof(account.status), "ACTIVE");
    if (!hash_pin(pin, account.pin_salt, account.pin_hash)) {
        fprintf(stderr, "Could not generate a secure salt for the account PIN.\n");
        return;
    }
    account.balance_cents = opening_balance;
    account.is_demo = 0;
    accounts[account_count++] = account;
    (void)snprintf(description, sizeof(description), "Verified opening %.20s",
                    kyc_reference);
    if (!add_ledger_row(number, NULL, "DEPOSIT", opening_balance,
                        description, "COMPLETED", "", opening_balance) ||
        !save_data()) {
        --account_count;
        transaction_count = original_count;
        return;
    }
    printf("VERIFIED account created. Number: %d | Routing: %s\n",
           number, account.routing);
}

static void display_accounts(void)
{
    const char *teller_pin_setting = getenv("FINOVA_TELLER_PIN");
    char teller_pin[32];
    size_t index;

    if (teller_pin_setting == NULL || teller_pin_setting[0] == '\0') {
        fprintf(stderr, "Account listing disabled: FINOVA_TELLER_PIN is not set.\n");
        return;
    }
    if (read_secret_line("Teller / sandbox operator PIN: ", teller_pin,
                         sizeof(teller_pin)) <= 0) {
        return;
    }
    if (constant_time_string_compare(teller_pin, teller_pin_setting) != 0) {
        fprintf(stderr, "Incorrect teller PIN. Account listing denied.\n");
        return;
    }

    puts("\nAccount | Status | Product");
    for (index = 0; index < account_count; ++index) {
        const Account *account = &accounts[index];

        printf("%d | %s%s | %s\n", account->number, account->status,
               account->locked ? " (LOCKED)" : "",
               account->product);
    }
}

static int matches_filter(const Transaction *transaction, const char *account_filter,
                          const char *type_filter, const char *status_filter,
                          const char *search_filter)
{
    char account_number[32];
    char searchable[REFERENCE_LENGTH + NOTE_LENGTH + REASON_LENGTH + PRODUCT_LENGTH + 64];
    char lower_search[NOTE_LENGTH];
    size_t index;

    (void)snprintf(account_number, sizeof(account_number), "%d",
                   transaction->account_number);
    if ((account_filter[0] != '\0' &&
         strcmp(account_number, account_filter) != 0) ||
        (type_filter[0] != '\0' &&
         strcmp(transaction->type, type_filter) != 0) ||
        (status_filter[0] != '\0' &&
         strcmp(transaction->status, status_filter) != 0)) {
        return 0;
    }
    if (search_filter[0] == '\0') {
        return 1;
    }
    (void)snprintf(searchable, sizeof(searchable), "%s %s %s %s",
                   transaction->reference, transaction->description,
                   transaction->reason, account_number);
    (void)snprintf(lower_search, sizeof(lower_search), "%s", search_filter);
    for (index = 0; searchable[index] != '\0'; ++index) {
        searchable[index] = (char)tolower((unsigned char)searchable[index]);
    }
    for (index = 0; lower_search[index] != '\0'; ++index) {
        lower_search[index] = (char)tolower((unsigned char)lower_search[index]);
    }
    return strstr(searchable, lower_search) != NULL;
}

static void display_transactions(void)
{
    char account_filter[32];
    char type_filter[PRODUCT_LENGTH];
    char status_filter[STATUS_LENGTH];
    char search_filter[NOTE_LENGTH] = "";
    size_t index;

    if (read_line("Account number filter (blank for all): ",
                  account_filter, sizeof(account_filter)) <= 0 ||
        read_line("Type filter (blank for all): ", type_filter,
                  sizeof(type_filter)) <= 0 ||
        read_line("Status filter (blank for all): ", status_filter,
                  sizeof(status_filter)) <= 0 ||
        read_line("Search reference / note (blank for all): ",
                  search_filter, sizeof(search_filter)) <= 0) {
        return;
    }
    trim(account_filter);
    trim(type_filter);
    trim(status_filter);
    trim(search_filter);
    puts("\nReference | Timestamp (UTC) | Account | Verification | Type | Amount | Description | Status | Reason | Balance");
    for (index = 0; index < transaction_count; ++index) {
        const Transaction *transaction = &transactions[index];
        const Account *account = find_account(transaction->account_number);
        char amount[64];
        char balance[64];
        const char *verification;

        if (!matches_filter(transaction, account_filter, type_filter, status_filter,
                            search_filter)) {
            continue;
        }
        verification = strcmp(transaction->type, "ACCOUNT_OPENING") == 0 &&
                strcmp(transaction->status, "DECLINED") == 0
            ? "OPENING NOT VERIFIED"
            : account == NULL ? "ACCOUNT NOT FOUND"
            : account->is_demo ? "SANDBOX / DEMO" : "VERIFIED";
        format_money(transaction->amount_cents, amount, sizeof(amount));
        format_money(transaction->balance_after_cents, balance, sizeof(balance));
        printf("%s | %s | %d | %s | %s | %s | %s | %s | %s | %s\n",
               transaction->reference, transaction->timestamp,
               transaction->account_number, verification, transaction->type, amount,
               transaction->description, transaction->status,
               transaction->reason, balance);
    }
}

static void seed_transaction(int account_number, const char *reference,
                             const char *timestamp, const char *type,
                             long long amount, const char *description,
                             long long balance)
{
    if (!add_transaction(account_number, reference, type, amount, description,
                         "COMPLETED", "", balance, timestamp)) {
        fprintf(stderr, "Could not construct demo ledger.\n");
    }
}

static int backup_file(const char *source_name, const char *backup_name)
{
    FILE *source = fopen(source_name, "rb");
    FILE *backup;
    unsigned char buffer[4096];
    size_t bytes;
    int success = 1;

    if (source == NULL) {
        return errno == ENOENT ? 1 : 0;
    }
    backup = fopen(backup_name, "wb");
    if (backup == NULL) {
        fprintf(stderr, "Could not create backup %s: %s\n", backup_name, strerror(errno));
        (void)fclose(source);
        return 0;
    }
    while ((bytes = fread(buffer, 1, sizeof(buffer), source)) > 0) {
        if (fwrite(buffer, 1, bytes, backup) != bytes) {
            success = 0;
            break;
        }
    }
    if (ferror(source)) {
        success = 0;
    }
    if (fclose(source) != 0) {
        success = 0;
    }
    if (fclose(backup) != 0) {
        success = 0;
    }
    if (!success) {
        (void)remove(backup_name);
        fprintf(stderr, "Could not back up %s.\n", source_name);
    }
    return success;
}

static int load_demo(void)
{
    char date[TIMESTAMP_LENGTH];
    size_t index;

    if (!backup_file(ACCOUNTS_FILE, ACCOUNTS_FILE ".bak") ||
        !backup_file(TRANSACTIONS_FILE, TRANSACTIONS_FILE ".bak")) {
        fprintf(stderr, "Demo reset aborted: existing data could not be backed up.\n");
        return 0;
    }

    memset(accounts, 0, sizeof(accounts));
    memset(transactions, 0, sizeof(transactions));
    account_count = 3;
    transaction_count = 0;

    accounts[0].number = 10010001;
    copy_text(accounts[0].name, sizeof(accounts[0].name), "Ram D");
    copy_text(accounts[0].product, sizeof(accounts[0].product), "Checking");
    copy_text(accounts[0].routing, sizeof(accounts[0].routing), "HARB0001001");
    copy_text(accounts[0].status, sizeof(accounts[0].status), "ACTIVE");
    if (!hash_pin("1234", accounts[0].pin_salt, accounts[0].pin_hash)) {
        fprintf(stderr, "Could not generate a secure salt for the demo PINs.\n");
        return 0;
    }
    accounts[0].balance_cents = DEMO_CHECKING_BALANCE;
    accounts[0].is_demo = 1;

    accounts[1].number = 10020002;
    copy_text(accounts[1].name, sizeof(accounts[1].name), "Murali K");
    copy_text(accounts[1].product, sizeof(accounts[1].product), "Savings");
    copy_text(accounts[1].routing, sizeof(accounts[1].routing), "HARB0002002");
    copy_text(accounts[1].status, sizeof(accounts[1].status), "ACTIVE");
    if (!hash_pin("2468", accounts[1].pin_salt, accounts[1].pin_hash)) {
        fprintf(stderr, "Could not generate a secure salt for the demo PINs.\n");
        return 0;
    }
    accounts[1].balance_cents = DEMO_SAVINGS_BALANCE;
    accounts[1].is_demo = 1;

    accounts[2].number = 20030003;
    copy_text(accounts[2].name, sizeof(accounts[2].name), "Meera R");
    copy_text(accounts[2].product, sizeof(accounts[2].product), "Business Reserve");
    copy_text(accounts[2].routing, sizeof(accounts[2].routing), "HARB0003003");
    copy_text(accounts[2].status, sizeof(accounts[2].status), "FROZEN");
    if (!hash_pin("9999", accounts[2].pin_salt, accounts[2].pin_hash)) {
        fprintf(stderr, "Could not generate a secure salt for the demo PINs.\n");
        return 0;
    }
    accounts[2].balance_cents = DEMO_RESERVE_BALANCE;
    accounts[2].is_demo = 1;

    timestamp_days_ago(date, sizeof(date), 4);
    seed_transaction(accounts[0].number, "TXN-DEMO-001", date, "DEPOSIT",
                     DEMO_CHECKING_BALANCE - INT64_C(65000),
                     "Opening checking balance",
                     DEMO_CHECKING_BALANCE - INT64_C(65000));
    timestamp_days_ago(date, sizeof(date), 3);
    seed_transaction(accounts[0].number, "TXN-DEMO-002", date, "DEPOSIT",
                     100000, "Monthly deposit",
                     DEMO_CHECKING_BALANCE + INT64_C(35000));
    timestamp_days_ago(date, sizeof(date), 4);
    seed_transaction(accounts[1].number, "TXN-DEMO-003", date, "DEPOSIT",
                     DEMO_SAVINGS_BALANCE, "Opening savings balance",
                     DEMO_SAVINGS_BALANCE);
    timestamp_days_ago(date, sizeof(date), 3);
    seed_transaction(accounts[2].number, "TXN-DEMO-004", date, "DEPOSIT",
                     DEMO_RESERVE_BALANCE + INT64_C(200000),
                     "Operating reserve funding",
                     DEMO_RESERVE_BALANCE + INT64_C(200000));
    timestamp_days_ago(date, sizeof(date), 2);
    seed_transaction(accounts[0].number, "TXN-DEMO-005", date, "WITHDRAWAL",
                     25000, "Utility payment",
                     DEMO_CHECKING_BALANCE + INT64_C(10000));
    timestamp_days_ago(date, sizeof(date), 2);
    seed_transaction(accounts[2].number, "TXN-DEMO-006", date, "WITHDRAWAL",
                     200000, "Supplier payment", DEMO_RESERVE_BALANCE);
    timestamp_days_ago(date, sizeof(date), 1);
    seed_transaction(accounts[0].number, "TXN-DEMO-007", date, "TRANSFER_OUT",
                     10000, "Transfer to 10020002", DEMO_CHECKING_BALANCE);
    seed_transaction(accounts[1].number, "TXN-DEMO-007", date, "TRANSFER_IN",
                     10000, "Transfer from 10010001",
                     DEMO_SAVINGS_BALANCE + INT64_C(10000));
    timestamp_days_ago(date, sizeof(date), 1);
    seed_transaction(accounts[1].number, "TXN-DEMO-008", date, "DEPOSIT",
                     20000, "Interest credit", DEMO_SAVINGS_BALANCE + INT64_C(30000));
    timestamp_days_ago(date, sizeof(date), 0);
    seed_transaction(accounts[1].number, "TXN-DEMO-009", date, "WITHDRAWAL",
                     30000, "Cash withdrawal", DEMO_SAVINGS_BALANCE);

    for (index = 0; index < transaction_count; ++index) {
        transactions[index].id = (int)index + 1;
    }
    if (transaction_count != 10) {
        fprintf(stderr, "Could not construct demo transactions.\n");
        return 0;
    }
    if (!save_data()) {
        return 0;
    }
    puts("SANDBOX / DEMO workspace loaded: three demo accounts and ten ledger entries.");
    return 1;
}

static void unlock_account(void)
{
    const char *teller_pin_setting = getenv("FINOVA_TELLER_PIN");
    char teller_pin[32];
    Account *account;
    Account original;
    size_t original_count;

    if (teller_pin_setting == NULL || teller_pin_setting[0] == '\0') {
        fprintf(stderr, "Account unlock disabled: FINOVA_TELLER_PIN is not set.\n");
        return;
    }
    if (read_secret_line("Teller / sandbox operator PIN: ", teller_pin,
                         sizeof(teller_pin)) <= 0) {
        return;
    }
    if (constant_time_string_compare(teller_pin, teller_pin_setting) != 0) {
        fprintf(stderr, "Incorrect teller PIN. Account unlock denied.\n");
        return;
    }
    if (!prompt_account("Account number: ", &account)) {
        return;
    }

    original = *account;
    original_count = transaction_count;
    account->locked = 0;
    account->failed_pin_attempts = 0;
    if (!add_ledger_row(account->number, NULL, "ACCOUNT_UNLOCKED", 0,
                        "Teller-authorized account unlock", "COMPLETED", "",
                        account->balance_cents) ||
        !save_data()) {
        *account = original;
        transaction_count = original_count;
        fprintf(stderr, "Account unlock could not be saved.\n");
        return;
    }
    printf("Account %d unlocked.\n", account->number);
}

static void reset_demo_from_menu(void)
{
    const char *teller_pin_setting = getenv("FINOVA_TELLER_PIN");
    char teller_pin[32];
    char confirmation[16];

    if (teller_pin_setting == NULL || teller_pin_setting[0] == '\0') {
        fprintf(stderr, "Demo reset denied: FINOVA_TELLER_PIN is not set.\n");
        return;
    }
    if (read_secret_line("Teller / sandbox operator PIN: ", teller_pin,
                         sizeof(teller_pin)) <= 0) {
        return;
    }
    if (constant_time_string_compare(teller_pin, teller_pin_setting) != 0) {
        fprintf(stderr, "Incorrect teller PIN. Demo reset denied.\n");
        return;
    }
    if (read_line("Type RESET exactly to confirm: ", confirmation,
                  sizeof(confirmation)) <= 0) {
        fprintf(stderr, "Demo reset cancelled.\n");
        return;
    }
    if (strcmp(confirmation, "RESET") != 0) {
        fprintf(stderr, "Demo reset cancelled: confirmation did not match exactly.\n");
        return;
    }
    (void)load_demo();
}

static void show_menu(void)
{
    puts("\nCore Banking Sandbox");
    puts("1. Create account");
    puts("2. Deposit");
    puts("3. Withdraw");
    puts("4. Account-to-account transfer");
    puts("5. Check balance");
    puts("6. Freeze / unfreeze account");
    puts("7. Close zero-balance account");
    puts("8. Display / filter transaction ledger");
    puts("9. List accounts");
    puts("10. Load Demo / Sandbox Accounts (reset)");
    puts("11. Unlock account (teller authorized)");
    puts("0. Exit");
}

int main(void)
{
    char input[32];

    if (!load_data()) {
        return EXIT_FAILURE;
    }
    if (account_count == 0 && !load_demo()) {
        return EXIT_FAILURE;
    }

    for (;;) {
        int choice = -1;
        int result;

        show_menu();
        result = read_line("Choose an option: ", input, sizeof(input));
        if (result == 0) {
            putchar('\n');
            break;
        }
        if (result < 0 || !parse_positive_int(input, &choice)) {
            if (strcmp(input, "0") != 0) {
                fprintf(stderr, "Enter an option from 0 to 11.\n");
                continue;
            }
        }
        if (strcmp(input, "0") == 0) {
            break;
        }
        switch (choice) {
        case 1: create_account(); break;
        case 2: deposit(); break;
        case 3: withdraw(); break;
        case 4: transfer(); break;
        case 5: check_balance(); break;
        case 6: change_status(); break;
        case 7: close_account(); break;
        case 8: display_transactions(); break;
        case 9: display_accounts(); break;
        case 10: reset_demo_from_menu(); break;
        case 11: unlock_account(); break;
        default: fprintf(stderr, "Enter an option from 0 to 11.\n"); break;
        }
    }
    puts("Goodbye.");
    return EXIT_SUCCESS;
}
