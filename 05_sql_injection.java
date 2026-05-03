// Vulnerable version
String username = request.getParameter("username");
String query = "SELECT * FROM users WHERE username = '" + username + "'";
Statement stmt = connection.createStatement();
ResultSet rs = stmt.executeQuery(query);

// Secure version
String usernameSafe = request.getParameter("username");
String querySafe = "SELECT * FROM users WHERE username = ?";

PreparedStatement stmtSafe = connection.prepareStatement(querySafe);
stmtSafe.setString(1, usernameSafe);

ResultSet rsSafe = stmtSafe.executeQuery();
