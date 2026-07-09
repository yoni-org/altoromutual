package com.ibm.security.appscan.altoromutual.model;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

/**
 * Tests for the {@link Feedback} bean and its "all feedback" sentinel.
 */
public class FeedbackTest {

    @Test
    public void constructorExposesEveryField() {
        Feedback feedback = new Feedback(1022L, "Jane Doe", "jane@altoromutual.com",
                "Great site", "I love the demo bank.");

        assertEquals(1022L, feedback.getFeedbackID());
        assertEquals("Jane Doe", feedback.getName());
        assertEquals("jane@altoromutual.com", feedback.getEmail());
        assertEquals("Great site", feedback.getSubject());
        assertEquals("I love the demo bank.", feedback.getMessage());
    }

    @Test
    public void feedbackAllSentinelIsStable() {
        // DBUtil.getFeedback() branches on this value to return every row.
        assertEquals(-999L, Feedback.FEEDBACK_ALL);
    }
}
