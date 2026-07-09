package com.ibm.security.appscan.altoromutual.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.BeforeClass;
import org.junit.Test;

import com.ibm.security.appscan.altoromutual.model.Account;
import com.ibm.security.appscan.altoromutual.model.Feedback;
import com.ibm.security.appscan.altoromutual.model.Transaction;
import com.ibm.security.appscan.altoromutual.model.User;

/**
 * Business-logic tests for {@link DBUtil}, the data-access layer of AltoroMutual.
 *
 * <p>These run against the application's own embedded Apache Derby database. To
 * keep the suite hermetic, {@code user.home} is pointed at a throwaway temp
 * directory <em>before</em> Derby (or the logger) is first touched, so a brand
 * new database is created and seeded with AltoroJ's standard demo data on the
 * first connection. That gives every run a known starting state (users jsmith,
 * jdoe, admin, ...; their savings/checking/credit-card accounts and the seeded
 * transaction ledger).</p>
 *
 * <p>Mutating tests (transfers, adding users/accounts, password changes) assert
 * on deltas or on freshly-created rows rather than on absolute seed values, so
 * they remain correct regardless of the order JUnit runs them in.</p>
 */
public class DBUtilTest {

    /** Credit-card account seeded for jsmith (fixed id in the schema). */
    private static final long JSMITH_CREDIT_CARD_ID = 4539082039396288L;

    @BeforeClass
    public static void seedIsolatedDatabase() throws Exception {
        File tempHome = Files.createTempDirectory("altoroj-test-home").toFile();
        tempHome.deleteOnExit();
        // Both Derby (jdbc:derby:altoro under derby.system.home) and Log4AltoroJ
        // derive their location from user.home; set it before any DB call so the
        // real home directory is never written to.
        System.setProperty("user.home", tempHome.getAbsolutePath());

        // First DB access creates the schema and inserts the demo seed data.
        assertTrue("seed user should authenticate", DBUtil.isValidUser("jsmith", "demo1234"));
    }

    // ---- authentication --------------------------------------------------

    @Test
    public void isValidUserAcceptsSeededCredentials() throws Exception {
        assertTrue(DBUtil.isValidUser("jsmith", "demo1234"));
        assertTrue(DBUtil.isValidUser("admin", "admin"));
    }

    @Test
    public void isValidUserRejectsWrongPassword() throws Exception {
        assertFalse(DBUtil.isValidUser("jsmith", "wrongpassword"));
    }

    @Test
    public void isValidUserRejectsBlankInput() throws Exception {
        assertFalse(DBUtil.isValidUser(null, "demo1234"));
        assertFalse(DBUtil.isValidUser("jsmith", null));
        assertFalse(DBUtil.isValidUser("", ""));
        assertFalse(DBUtil.isValidUser("   ", "   "));
    }

    // ---- user lookup -----------------------------------------------------

    @Test
    public void getUserInfoReturnsProfileForRegularUser() throws Exception {
        User user = DBUtil.getUserInfo("jsmith");
        assertNotNull(user);
        assertEquals("jsmith", user.getUsername());
        assertEquals("John", user.getFirstName());
        assertEquals("Smith", user.getLastName());
        assertEquals(User.Role.User, user.getRole());
    }

    @Test
    public void getUserInfoMarksAdminRole() throws Exception {
        User admin = DBUtil.getUserInfo("admin");
        assertNotNull(admin);
        assertEquals(User.Role.Admin, admin.getRole());
    }

    @Test
    public void getUserInfoReturnsNullForUnknownUser() throws Exception {
        assertNull(DBUtil.getUserInfo("no.such.user"));
        assertNull(DBUtil.getUserInfo(""));
    }

    // ---- accounts --------------------------------------------------------

    @Test
    public void getAccountsReturnsSeededAccountsForUser() throws Exception {
        Account[] accounts = DBUtil.getAccounts("jsmith");
        assertNotNull(accounts);

        List<String> names = accountNames(accounts);
        assertTrue("expected a savings account", names.contains(DBUtil.SAVINGS_ACCOUNT_NAME));
        assertTrue("expected a checking account", names.contains(DBUtil.CHECKING_ACCOUNT_NAME));
        assertTrue("expected a credit card account", names.contains(DBUtil.CREDIT_CARD_ACCOUNT_NAME));
    }

    @Test
    public void getAccountsReturnsNullForBlankUser() throws Exception {
        assertNull(DBUtil.getAccounts(null));
        assertNull(DBUtil.getAccounts(""));
    }

    @Test
    public void getAccountLooksUpByAccountId() throws Exception {
        Account creditCard = DBUtil.getAccount(JSMITH_CREDIT_CARD_ID);
        assertNotNull(creditCard);
        assertEquals(JSMITH_CREDIT_CARD_ID, creditCard.getAccountId());
        assertEquals(DBUtil.CREDIT_CARD_ACCOUNT_NAME, creditCard.getAccountName());
        assertEquals(100.42, creditCard.getBalance(), 0.0001);
    }

    @Test
    public void getAccountReturnsNullForUnknownId() throws Exception {
        assertNull(DBUtil.getAccount(11111111L));
    }

    @Test
    public void getBankUsernamesIncludesEverySeedUser() {
        List<String> users = Arrays.asList(DBUtil.getBankUsernames());
        assertTrue(users.containsAll(Arrays.asList("admin", "jsmith", "jdoe", "sspeed", "tuser")));
    }

    @Test
    public void addAccountCreatesAdditionalAccountForUser() throws Exception {
        int before = DBUtil.getAccounts("sspeed").length;

        assertNull("addAccount should succeed", DBUtil.addAccount("sspeed", DBUtil.SAVINGS_ACCOUNT_NAME));

        Account[] after = DBUtil.getAccounts("sspeed");
        assertEquals(before + 1, after.length);
    }

    // ---- user management -------------------------------------------------

    @Test
    public void addUserThenAuthenticateAndLookUp() throws Exception {
        assertNull(DBUtil.addUser("qauser", "qapass", "Quinn", "Analyst"));

        assertTrue(DBUtil.isValidUser("qauser", "qapass"));
        User user = DBUtil.getUserInfo("qauser");
        assertNotNull(user);
        assertEquals("Quinn", user.getFirstName());
        assertEquals("Analyst", user.getLastName());
        assertEquals(User.Role.User, user.getRole());
    }

    @Test
    public void changePasswordInvalidatesOldAndAcceptsNew() throws Exception {
        // tuser is a seed account used only by this test.
        assertTrue(DBUtil.isValidUser("tuser", "tuser"));

        assertNull(DBUtil.changePassword("tuser", "s3cret!"));

        assertFalse("old password must stop working", DBUtil.isValidUser("tuser", "tuser"));
        assertTrue("new password must work", DBUtil.isValidUser("tuser", "s3cret!"));
    }

    // ---- transfers -------------------------------------------------------

    @Test
    public void transferMovesFundsBetweenOwnAccounts() throws Exception {
        Account savings = findAccount("jsmith", DBUtil.SAVINGS_ACCOUNT_NAME);
        Account checking = findAccount("jsmith", DBUtil.CHECKING_ACCOUNT_NAME);
        double savingsBefore = savings.getBalance();
        double checkingBefore = checking.getBalance();
        double amount = 250.00;

        // debit = origin (savings, goes down), credit = destination (checking, goes up)
        String error = DBUtil.transferFunds("jsmith", checking.getAccountId(),
                savings.getAccountId(), amount);
        assertNull("transfer should succeed", error);

        double savingsAfter = findAccount("jsmith", DBUtil.SAVINGS_ACCOUNT_NAME).getBalance();
        double checkingAfter = findAccount("jsmith", DBUtil.CHECKING_ACCOUNT_NAME).getBalance();

        assertEquals(savingsBefore - amount, savingsAfter, 0.0001);
        assertEquals(checkingBefore + amount, checkingAfter, 0.0001);
    }

    @Test
    public void transferRejectsInvalidOriginatingAccount() throws Exception {
        Account checking = findAccount("jsmith", DBUtil.CHECKING_ACCOUNT_NAME);

        String error = DBUtil.transferFunds("jsmith", checking.getAccountId(), 22222222L, 10.0);
        assertEquals("Originating account is invalid", error);
    }

    @Test
    public void transferRejectsInvalidDestinationAccount() throws Exception {
        Account savings = findAccount("jsmith", DBUtil.SAVINGS_ACCOUNT_NAME);

        String error = DBUtil.transferFunds("jsmith", 33333333L, savings.getAccountId(), 10.0);
        assertEquals("Destination account is invalid", error);
    }

    // ---- transactions ----------------------------------------------------

    @Test
    public void getTransactionsReturnsSeededLedgerForUser() throws Exception {
        Account[] accounts = DBUtil.getAccounts("jsmith");
        Transaction[] transactions = DBUtil.getTransactions(null, null, accounts, -1);

        assertNotNull(transactions);
        assertTrue("jsmith's seeded accounts should have transactions", transactions.length > 0);
        for (Transaction tx : transactions) {
            assertNotNull(tx.getTransactionType());
            assertNotNull(tx.getDate());
        }
    }

    @Test
    public void getTransactionsReturnsNullWithNoAccounts() throws Exception {
        assertNull(DBUtil.getTransactions(null, null, new Account[0], -1));
        assertNull(DBUtil.getTransactions(null, null, null, -1));
    }

    // ---- feedback --------------------------------------------------------

    @Test
    public void storeFeedbackPersistsAndIsRetrievable() {
        long id = DBUtil.storeFeedback("Pat Customer", "pat@example.com",
                "Question", "How do I open a new account?");
        assertTrue("a generated id should be returned", id > 0);

        ArrayList<Feedback> byId = DBUtil.getFeedback(id);
        assertEquals(1, byId.size());
        assertEquals("Question", byId.get(0).getSubject());
        assertEquals("Pat Customer", byId.get(0).getName());

        ArrayList<Feedback> all = DBUtil.getFeedback(Feedback.FEEDBACK_ALL);
        boolean found = false;
        for (Feedback fb : all) {
            if (fb.getFeedbackID() == id) {
                found = true;
                break;
            }
        }
        assertTrue("stored feedback should appear in the full list", found);
    }

    // ---- helpers ---------------------------------------------------------

    private static List<String> accountNames(Account[] accounts) {
        List<String> names = new ArrayList<String>();
        for (Account account : accounts) {
            names.add(account.getAccountName());
        }
        return names;
    }

    private static Account findAccount(String username, String accountName) throws Exception {
        for (Account account : DBUtil.getAccounts(username)) {
            if (accountName.equals(account.getAccountName())) {
                return account;
            }
        }
        throw new IllegalStateException("seed account not found: " + username + "/" + accountName);
    }
}
