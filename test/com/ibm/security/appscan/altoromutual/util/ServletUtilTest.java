package com.ibm.security.appscan.altoromutual.util;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.HashMap;

import org.junit.After;
import org.junit.Test;

/**
 * Tests for the pure helpers in {@link ServletUtil}: the demo-property lookup
 * that toggles optional behavior, and the two output sanitizers. These do not
 * touch the servlet container or the database.
 */
public class ServletUtilTest {

    @After
    public void clearDemoProperties() {
        // demoProperties is process-global static state; reset it so tests stay
        // independent and DBUtil's reinitialize check is unaffected.
        ServletUtil.demoProperties = null;
    }

    @Test
    public void getAppPropertyReturnsEmptyStringWhenAbsent() {
        ServletUtil.demoProperties = null;
        assertEquals("", ServletUtil.getAppProperty("does.not.exist"));
    }

    @Test
    public void getAppPropertyReturnsConfiguredValue() {
        ServletUtil.demoProperties = new HashMap<String, String>();
        ServletUtil.demoProperties.put("database.alternateDataSource", "jdbc/AltoroDB");
        assertEquals("jdbc/AltoroDB", ServletUtil.getAppProperty("database.alternateDataSource"));
    }

    @Test
    public void isAppPropertyTrueRecognizesTrueValue() {
        ServletUtil.demoProperties = new HashMap<String, String>();
        ServletUtil.demoProperties.put("enableFeedbackRetention", "true");
        assertTrue(ServletUtil.isAppPropertyTrue("enableFeedbackRetention"));
    }

    @Test
    public void isAppPropertyTrueIsFalseForOtherValues() {
        ServletUtil.demoProperties = new HashMap<String, String>();
        ServletUtil.demoProperties.put("enableFeedbackRetention", "false");
        assertFalse(ServletUtil.isAppPropertyTrue("enableFeedbackRetention"));
        assertFalse(ServletUtil.isAppPropertyTrue("unset.property"));
    }

    @Test
    public void sanitizeWebEscapesHtmlMarkup() {
        assertEquals("&lt;script&gt;", ServletUtil.sanitizeWeb("<script>"));
        // Plain text is passed through unchanged.
        assertEquals("hello world", ServletUtil.sanitizeWeb("hello world"));
    }

    @Test
    public void regexSanitizerBlanksScriptPayloads() {
        assertEquals("", ServletUtil.sanitzieHtmlWithRegex("<script>alert(1)</script>"));
        assertEquals("", ServletUtil.sanitzieHtmlWithRegex("<img src=x onerror=alert(1)>"));
    }

    @Test
    public void regexSanitizerLeavesBenignInputAlone() {
        assertEquals("Hello, AltoroMutual", ServletUtil.sanitzieHtmlWithRegex("Hello, AltoroMutual"));
    }
}
