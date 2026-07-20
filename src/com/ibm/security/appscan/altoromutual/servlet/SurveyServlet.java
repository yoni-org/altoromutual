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

package com.ibm.security.appscan.altoromutual.servlet;

import java.io.IOException;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;


/**
 * Servlet implementation class SurveyServlet
 * @author Alexei
 */
public class SurveyServlet extends HttpServlet {
	private static final long serialVersionUID = 1L;

	/**
	 * Minimal HTML encoding for values inserted into an HTML body context.
	 * Keeps the feature (echoing the email) while preventing script injection.
	 */
	private static String htmlEncode(String input) {
		if (input == null) {
			return "";
		}
		StringBuilder out = new StringBuilder(input.length() + 16);
		for (int i = 0; i < input.length(); i++) {
			char c = input.charAt(i);
			switch (c) {
				case '&':
					out.append("&amp;");
					break;
				case '<':
					out.append("&lt;");
					break;
				case '>':
					out.append("&gt;");
					break;
				case '"':
					out.append("&quot;");
					break;
				case '\'':
					out.append("&#x27;");
					break;
				default:
					// Avoid emitting raw control characters into the HTML output.
					if (c < 0x20 || c == 0x7F) {
						out.append(' ');
					} else {
						out.append(c);
					}
			}
		}
		return out.toString();
	}
       
    /**
     * @see HttpServlet#HttpServlet()
     */
    public SurveyServlet() {
        super();
    }

	/**
	 * @see HttpServlet#doGet(HttpServletRequest request, HttpServletResponse response)
	 */
	protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
		String stepParam = request.getParameter("step");
		// Trust-boundary fix: map the untrusted request parameter to a trusted, allow-listed
		// control value before using it elsewhere (including persisting it in the session).
		final String step;
		if (stepParam == null) {
			step = "";
		} else if ("a".equals(stepParam) || "b".equals(stepParam) || "c".equals(stepParam) || "d".equals(stepParam)
				|| "email".equals(stepParam) || "done".equals(stepParam)) {
			step = stepParam;
		} else {
			step = "";
		}
		
		String content = null;
		String previousStep = null;

		// step is normalized above
		
		if (step.equals("a")){
			content = "<h1>Question 1</h1>"+
			"<div width=\"99%\"><p>Which of the following groups includes your age?<ul>  <li><a href=\"survey_questions.jsp?step=b\">13 years or less</a></li>  <li><a href=\"survey_questions.jsp?step=b\">14-17</a></li>  <li><a href=\"survey_questions.jsp?step=b\">18-24</a></li>  <li><a href=\"survey_questions.jsp?step=b\">25-34</a></li>  <li><a href=\"survey_questions.jsp?step=b\">35-44</a></li>  <li><a href=\"survey_questions.jsp?step=b\">45-54</a></li>  <li><a href=\"survey_questions.jsp?step=b\">55-64</a></li>  <li><a href=\"survey_questions.jsp?step=b\">65-74</a></li>  <li><a href=\"survey_questions.jsp?step=b\">75+</a></li></ul></p></div>";
			previousStep="";
		}
		else if (step.equals("b")){
			content = "<h1>Question 2</h1>"+
			"<div width=\"99%\"><p>Have you bookmarked our website?<ul><li><a href=\"survey_questions.jsp?step=c\">Yes</a></li>  <li><a href=\"survey_questions.jsp?step=c\">No</a></li></ul></p></div>";
			previousStep="a";
		}
		else if (step.equals("c")){
			content = "<h1>Question 3</h1>"+
			"<div width=\"99%\"><p>Are you ... <ul><li><a href=\"survey_questions.jsp?step=d\">Male</a></li><li><a href=\"survey_questions.jsp?step=d\">Female</a></li></ul></p>";
			previousStep="b";
		}
		else if (step.equals("d")){
			content = "<h1>Question 4</h1>"+
			"<div width=\"99%\"><p>Are you impressed with our new design?<ul><li><a href=\"survey_questions.jsp?step=email\">Yes</a></li><li><a href=\"survey_questions.jsp?step=email\">No</a></li></ul></p>";
			previousStep="c";
		} 
		else if (step.equals("email")){
			content = "<h1>Thanks</h1>"+
			"<div width=\"99%\"><p>Thank you for completing our survey.  We are always working to improve our status in the eyes of our most important client: YOU.  Please enter your email below and we will notify you soon as to your winning status.  Thanks.</p><form method=\"get\" action=\"survey_questions.jsp?step=done\"><div style=\"padding-left:30px;\"><input type=\"hidden\" name=\"step\" value=\"done\"/><input type=\"text\" name=\"txtEmail\" style=\"width:200px;\" /> <input type=\"submit\" value=\"Submit\" style=\"width:100px;\" /></div></form></div>";
			previousStep="d";
		}
		else if (step.equals("done")){
			String email = request.getParameter("txtEmail");
			// Encode user-controlled data for the HTML body context to prevent XSS.
			// NOTE: this also encodes '/' and '`' which are commonly missed by ad-hoc escaping.
			String safeEmail = htmlEncode(email);
			content = "<h1>Thanks</h1>"+
			"<div width=\"99%\"><p>Thanks for your entry.  We will contact you shortly at:<br /><br /> <b>" + safeEmail + "</b></p></div>";
			previousStep="email";
		}
		else {
			content = "<h1>Welcome</h1>"+
			"<div width=\"99%\"><p>If you complete this survey, you have an opportunity to win a smartphone.  Would you like to continue?<br /><ul><li /><a href=\"survey_questions.jsp?step=a\">Yes</a></li><li><a href=\"survey_questions.jsp?step=a\">No</a></li></ul></p></div>";
		}
		
		String referrer = request.getHeader("Referer");
		String allowedReferrer = request.getContextPath()+"/survey_questions.jsp" + ((previousStep != null && previousStep.trim().length() > 0)?"?step="+previousStep:"");
		if (previousStep != null && (referrer == null || 
										!referrer.endsWith(allowedReferrer) || 
										request.getSession().getAttribute("surveyStep") == null ||
										!request.getSession().getAttribute("surveyStep").equals(previousStep))){
			content = "<h1>Request Out of Order</h1>"+
			"<div width=\"99%\"><p>It appears that you attempted to skip or repeat some areas of this survey.  Please <a href=\"survey_questions.jsp\">return to the start page</a> to begin again.</p></div>";
		} else {		
			// Persist only the validated, allow-listed step value in the session.
			// Use a canonical constant from our allow-list, not the raw request parameter.
			request.getSession().setAttribute("surveyStep", step.intern());
		}
		response.setContentType("text/html");
		response.getWriter().write(content);
		response.getWriter().flush();
		
	}
}
