package com.ibm.security.appscan.altoromutual.model;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import java.util.Date;

import org.junit.Test;

import com.ibm.security.appscan.altoromutual.model.User.Role;

/**
 * Tests for the {@link User} model: accessors, the default role, and role
 * promotion. These pin down the authorization-relevant state that the servlet
 * and API filters branch on.
 */
public class UserTest {

    @Test
    public void constructorExposesUserFields() {
        User user = new User("jsmith", "John", "Smith");

        assertEquals("jsmith", user.getUsername());
        assertEquals("John", user.getFirstName());
        assertEquals("Smith", user.getLastName());
    }

    @Test
    public void newUserDefaultsToNonAdminRole() {
        User user = new User("jsmith", "John", "Smith");
        assertEquals(Role.User, user.getRole());
    }

    @Test
    public void roleCanBePromotedToAdmin() {
        User user = new User("admin", "Admin", "User");
        user.setRole(Role.Admin);
        assertEquals(Role.Admin, user.getRole());
    }

    @Test
    public void lastAccessDateIsInitializedAndSettable() {
        User user = new User("jsmith", "John", "Smith");
        assertNotNull(user.getLastAccessDate());

        Date epoch = new Date(0L);
        user.setLastAccessDate(epoch);
        assertEquals(epoch, user.getLastAccessDate());
    }
}
