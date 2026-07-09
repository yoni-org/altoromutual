package com.ibm.security.appscan.altoromutual.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import java.util.Date;

import org.junit.Test;

/**
 * Tests for the {@link Transaction} model. The constructor argument order is
 * easy to get wrong (id, accountId, date, type, amount), so these assert each
 * field lands where the ledger view expects it.
 */
public class TransactionTest {

    @Test
    public void constructorMapsEveryFieldToItsAccessor() {
        Date when = new Date(1_500_000_000_000L);
        Transaction tx = new Transaction(2311, 800002L, when, "Deposit", 100.72);

        assertEquals(2311, tx.getTransactionId());
        assertEquals(800002L, tx.getAccountId());
        assertEquals(when, tx.getDate());
        assertEquals("Deposit", tx.getTransactionType());
        assertEquals(100.72, tx.getAmount(), 0.0001);
    }

    @Test
    public void withdrawalsCarryNegativeAmount() {
        Transaction tx = new Transaction(2312, 800003L, new Date(), "Withdrawal", -100.72);
        assertNotNull(tx.getDate());
        assertEquals(-100.72, tx.getAmount(), 0.0001);
        assertEquals("Withdrawal", tx.getTransactionType());
    }
}
