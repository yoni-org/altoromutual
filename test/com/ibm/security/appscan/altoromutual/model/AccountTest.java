package com.ibm.security.appscan.altoromutual.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Business-logic tests for the {@link Account} model: field accessors and the
 * Base64 serialization used to carry the account list in the AltoroAccounts
 * cookie.
 */
public class AccountTest {

    @Test
    public void constructorExposesAccountFields() {
        Account account = new Account(800002L, "Savings", 10000.42);

        assertEquals(800002L, account.getAccountId());
        assertEquals("Savings", account.getAccountName());
        assertEquals(10000.42, account.getBalance(), 0.0001);
    }

    @Test
    public void base64ListRoundTripsAllAccounts() {
        Account[] original = new Account[] {
                new Account(800002L, "Savings", 10000.42),
                new Account(800003L, "Checking", 15000.39),
                new Account(4539082039396288L, "Credit Card", 100.42),
        };

        String encoded = Account.toBase64List(original);
        Account[] decoded = Account.fromBase64List(encoded);

        assertEquals(original.length, decoded.length);
        for (int i = 0; i < original.length; i++) {
            assertEquals(original[i].getAccountId(), decoded[i].getAccountId());
            assertEquals(original[i].getAccountName(), decoded[i].getAccountName());
            assertEquals(original[i].getBalance(), decoded[i].getBalance(), 0.0001);
        }
    }

    @Test
    public void base64ListHandlesSingleAccount() {
        Account[] decoded = Account.fromBase64List(
                Account.toBase64List(new Account[] { new Account(800000L, "Corporate", 52394783.61) }));

        assertEquals(1, decoded.length);
        assertEquals("Corporate", decoded[0].getAccountName());
        assertEquals(52394783.61, decoded[0].getBalance(), 0.0001);
    }

    @Test
    public void getAccountReturnsNullForBlankAccountNumber() throws Exception {
        assertNull(Account.getAccount((String) null));
        assertNull(Account.getAccount(""));
        assertNull(Account.getAccount("   "));
    }

    @Test
    public void toBase64ListIsNotPlainText() {
        // The encoded form must actually be Base64, not the raw "id~name~bal|" string.
        String encoded = Account.toBase64List(new Account[] { new Account(1L, "Checking", 5.0) });
        assertTrue(encoded.length() > 0);
        assertEquals(-1, encoded.indexOf('~'));
        assertEquals(-1, encoded.indexOf('|'));
    }
}
