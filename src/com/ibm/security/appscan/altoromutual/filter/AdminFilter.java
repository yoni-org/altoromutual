/**
This application is for demonstration use only. It contains known application security
vulnerabilities that were created expressly for demonstrating the functionality of
application security testing tools. These vulnerabilities may present risks to the
technical environment in which the application is installed. You must delete and
uninstall this demonstration application upon completion of the demonstration for
which it is intended. 

IBM DISCLAIMS ALL LIABILITY OF ANY KIND RESULTING FROM YOUR USE OF THE APPLICATION
OR YOUR FAILURE TO DELETE THE APPLICATION FROM YOUR ENVIRONMENT UPON COMPLETION OF
A DEMONSTRATION. IT IS YOUR RESPONSIBILITY TO DETERMINE IF THE PROGRAM IS APPROPRIATE
OR SAFE FOR YOUR TECHNICAL ENVIRONMENT. NEVER INSTALL THE APPLICATION IN A PRODUCTION
ENVIRONMENT. YOU ACKNOWLEDGE AND ACCEPT ALL RISKS ASSOCIATED WITH THE USE OF THE APPLICATION.

IBM AltoroJ
(c) Copyright IBM Corp. 2008, 2013 All Rights Reserved.
 */
package com.ibm.security.appscan.altoromutual.filter;

import javax.servlet.Filter;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.FilterChain;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import com.ibm.security.appscan.altoromutual.model.User;
import com.ibm.security.appscan.altoromutual.model.User.Role;
import com.ibm.security.appscan.altoromutual.util.ServletUtil;

import java.io.IOException;

/**
 * This filter class controls access to administrator sections of the application  
 * @author Alexei
 *
 */
public class AdminFilter implements Filter {
	/* (non-Java-doc)
	 * @see java.lang.Object#Object()
	 */
	public AdminFilter() {
		super();
	}

	/* (non-Java-doc)
	 * @see javax.servlet.Filter#init(FilterConfig arg0)
	 */
	public void init(FilterConfig arg0) throws ServletException {
		// do nothing
	}

	/* (non-Java-doc)
	 * @see javax.servlet.Filter#doFilter(ServletRequest arg0, ServletResponse arg1, FilterChain arg2)
	 */
	public void doFilter(ServletRequest req, ServletResponse resp, FilterChain chain) throws IOException, ServletException {
		if (req instanceof HttpServletRequest){
			//someone logged in through admin-only section of the site
			HttpServletRequest request = (HttpServletRequest)req;
			// Do not rely on a separate session "admin" flag for authorization.
			// Only a real logged-in User with the Admin role may access admin pages.
			// Authorization for admin endpoints must be based on a trusted server-side
			// user identity (the session User) and not on any client-controlled input.
			User sessionUser = null;
			Object userAttr = request.getSession().getAttribute(ServletUtil.SESSION_ATTR_USER);
			if (userAttr instanceof User) {
				sessionUser = (User) userAttr;
			}

			// Always allow the admin login endpoints through so an unauthenticated user
			// can reach the login page.
			String uri = request.getRequestURI();
			if (uri != null && (uri.endsWith("/admin/login.jsp") || uri.endsWith("/admin/doAdminLogin"))) {
				chain.doFilter(req, resp);
				return;
			}

			// Require an authenticated session user.
			if (sessionUser == null) {
				((HttpServletResponse) resp).sendRedirect(request.getContextPath() + "/login.jsp");
				return;
			}

			// Re-check the user's role against the authoritative data store.
			// IMPORTANT: only trust a role fetched server-side using the authenticated
			// username from the session; never trust a role value supplied by the client.
			try {
				String username = sessionUser.getUsername();
				if (username != null) {
					User freshUser = com.ibm.security.appscan.altoromutual.util.DBUtil.getUserInfo(username);
					Role role = (freshUser != null) ? freshUser.getRole() : null;
					if (Role.Admin.equals(role)) {
						chain.doFilter(req, resp);
						return;
					}
				}
			} catch (Exception e) {
				// Treat lookup failures as non-admin.
			}

			((HttpServletResponse) resp).sendRedirect(request.getContextPath() + "/bank/main.jsp");
			return;
		}
	}

	/* (non-Java-doc)
	 * @see javax.servlet.Filter#destroy()
	 */
	public void destroy() {
		// do nothing
	}

}