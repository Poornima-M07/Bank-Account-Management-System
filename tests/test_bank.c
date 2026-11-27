#define _POSIX_C_SOURCE 200809L
#define BANK_TEST
#define main bank_program_main
#include "../bank.c"
#undef main

#include <unistd.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "Check failed at %s:%d: %s\n", \
                    __FILE__, __LINE__, #condition); \
            return 0; \
        } \
    } while (0)

static void reset_state(void)
{
    memset(accounts, 0, sizeof(accounts));
    memset(transactions, 0, sizeof(transactions));
    account_count = 0;
    transaction_count = 0;
}

static int use_input(const char *text, FILE **input, int *saved_stdin)
{
    *input = tmpfile();
    if (*input == NULL || fputs(text, *input) < 0 || fflush(*input) != 0 ||
        fseek(*input, 0, SEEK_SET) != 0) {
        return 0;
    }
    *saved_stdin = dup(STDIN_FILENO);
    if (*saved_stdin < 0 || dup2(fileno(*input), STDIN_FILENO) < 0) {
        return 0;
    }
    clearerr(stdin);
    return 1;
}

static void restore_input(FILE *input, int saved_stdin)
{
    (void)dup2(saved_stdin, STDIN_FILENO);
    (void)close(saved_stdin);
    clearerr(stdin);
    (void)fclose(input);
}

static int test_pbkdf2_vector(void)
{
    static const char expected[] =
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b";
    unsigned char derived[32];
    char actual[65];
    size_t index;

    CHECK(pbkdf2_sha256((const unsigned char *)"password", 8,
                        (const unsigned char *)"salt", 4, 1, derived));
    for (index = 0; index < sizeof(derived); ++index) {
        (void)snprintf(actual + index * 2, 3, "%02x", derived[index]);
    }
    actual[64] = '\0';
    CHECK(strcmp(actual, expected) == 0);
    return 1;
}

static int test_failed_transfer_rolls_back(void)
{
    FILE *input;
    int saved_stdin;
    long long sender_balance = INT64_C(100000);
    long long receiver_balance = INT64_C(200000);

    reset_state();
    accounts[0].number = 1001;
    copy_text(accounts[0].status, sizeof(accounts[0].status), "ACTIVE");
    accounts[0].balance_cents = sender_balance;
    CHECK(hash_pin("1234", accounts[0].pin_salt, accounts[0].pin_hash));
    accounts[1].number = 1002;
    copy_text(accounts[1].status, sizeof(accounts[1].status), "ACTIVE");
    accounts[1].balance_cents = receiver_balance;
    account_count = 2;
    CHECK(use_input("1001\n1002\n10\nrollback test\n1234\n",
                    &input, &saved_stdin));

    test_save_call_count = 0;
    test_fail_save_call = 2;
    transfer();
    test_fail_save_call = 0;
    restore_input(input, saved_stdin);

    CHECK(accounts[0].balance_cents == sender_balance);
    CHECK(accounts[1].balance_cents == receiver_balance);
    CHECK(transaction_count == 0);
    return 1;
}

static int test_daily_withdrawal_limit(void)
{
    char today[TIMESTAMP_LENGTH];

    reset_state();
    accounts[0].number = 1001;
    copy_text(accounts[0].status, sizeof(accounts[0].status), "ACTIVE");
    accounts[0].balance_cents = INT64_C(1000000);
    account_count = 1;
    CHECK(timestamp_now(today, sizeof(today)));
    transactions[0].account_number = accounts[0].number;
    copy_text(transactions[0].timestamp, sizeof(transactions[0].timestamp), today);
    copy_text(transactions[0].type, sizeof(transactions[0].type), "WITHDRAWAL");
    copy_text(transactions[0].status, sizeof(transactions[0].status), "COMPLETED");
    transactions[0].amount_cents = INT64_C(400000);
    transaction_count = 1;

    CHECK(!validate_transaction(INT64_C(100001), &accounts[0], "WITHDRAWAL",
                                1, "daily limit test"));
    CHECK(transaction_count == 2);
    CHECK(strcmp(transactions[1].status, "DECLINED") == 0);
    CHECK(strstr(transactions[1].reason, "Daily withdrawal limit") != NULL);
    CHECK(accounts[0].balance_cents == INT64_C(1000000));
    return 1;
}

static int test_three_wrong_pins_lock_account(void)
{
    FILE *input;
    int saved_stdin;
    int attempt;

    reset_state();
    accounts[0].number = 1001;
    copy_text(accounts[0].status, sizeof(accounts[0].status), "ACTIVE");
    accounts[0].balance_cents = INT64_C(100000);
    CHECK(hash_pin("1234", accounts[0].pin_salt, accounts[0].pin_hash));
    account_count = 1;
    CHECK(use_input("0000\n0000\n0000\n", &input, &saved_stdin));

    for (attempt = 0; attempt < 3; ++attempt) {
        CHECK(verify_pin(&accounts[0], "TEST_ACTION") == 0);
    }
    restore_input(input, saved_stdin);

    CHECK(accounts[0].failed_pin_attempts == 3);
    CHECK(accounts[0].locked == 1);
    CHECK(transaction_count == 3);
    return 1;
}

static int test_teller_pin_required(void)
{
    CHECK(unsetenv("FINOVA_TELLER_PIN") == 0);
    reset_state();
    create_account();
    CHECK(account_count == 0);
    CHECK(transaction_count == 0);
    return 1;
}

int main(void)
{
    char original_directory[PATH_MAX];
    char test_directory[] = "/tmp/bank-test-XXXXXX";
    int success;

    if (getcwd(original_directory, sizeof(original_directory)) == NULL ||
        mkdtemp(test_directory) == NULL || chdir(test_directory) != 0) {
        perror("Could not prepare test directory");
        return EXIT_FAILURE;
    }
    success = test_pbkdf2_vector() &&
              test_failed_transfer_rolls_back() &&
              test_daily_withdrawal_limit() &&
              test_three_wrong_pins_lock_account() &&
              test_teller_pin_required();
    (void)unlink("accounts.dat");
    (void)unlink("accounts.dat.tmp");
    (void)unlink("transactions.log");
    (void)unlink("transactions.log.tmp");
    if (chdir(original_directory) != 0) {
        perror("Could not restore working directory");
        return EXIT_FAILURE;
    }
    (void)rmdir(test_directory);
    if (!success) {
        return EXIT_FAILURE;
    }
    puts("All bank tests passed.");
    return EXIT_SUCCESS;
}
