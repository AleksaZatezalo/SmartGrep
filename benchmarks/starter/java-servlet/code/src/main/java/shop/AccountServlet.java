package shop;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class AccountServlet extends HttpServlet {
    private final Connection conn;

    public AccountServlet(Connection conn) {
        this.conn = conn;
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String action = req.getParameter("action");
        try {
            if ("byName".equals(action)) {
                findByName(req, resp);
            } else if ("byId".equals(action)) {
                findById(req, resp);
            } else {
                findByEmail(req, resp);
            }
        } catch (SQLException e) {
            resp.sendError(500);
        }
    }

    private void findByName(HttpServletRequest req, HttpServletResponse resp) throws SQLException, IOException {
        String name = req.getParameter("name");
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT id, email FROM accounts WHERE name = '" + name + "'");
        while (rs.next()) {
            resp.getWriter().println(rs.getString("email"));
        }
    }

    private void findById(HttpServletRequest req, HttpServletResponse resp) throws SQLException, IOException {
        int id = Integer.parseInt(req.getParameter("id"));
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT id, email FROM accounts WHERE id = " + id);
        while (rs.next()) {
            resp.getWriter().println(rs.getString("email"));
        }
    }

    private void findByEmail(HttpServletRequest req, HttpServletResponse resp) throws SQLException, IOException {
        String email = req.getParameter("email");
        PreparedStatement ps = conn.prepareStatement("SELECT id, name FROM accounts WHERE email = ?");
        ps.setString(1, email);
        ResultSet rs = ps.executeQuery();
        while (rs.next()) {
            resp.getWriter().println(rs.getString("name"));
        }
    }
}
