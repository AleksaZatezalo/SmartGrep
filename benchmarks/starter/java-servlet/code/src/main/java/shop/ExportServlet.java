package shop;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Set;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ExportServlet extends HttpServlet {
    private static final File EXPORT_DIR = new File("/var/shop/exports");
    private static final Set<String> FORMATS = Set.of("csv", "json", "xml");

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("file");
        File f = new File(EXPORT_DIR, name);
        try (FileInputStream in = new FileInputStream(f); OutputStream out = resp.getOutputStream()) {
            in.transferTo(out);
        }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String format = req.getParameter("format");
        if (!FORMATS.contains(format)) {
            resp.sendError(400);
            return;
        }
        File f = new File(EXPORT_DIR, "latest." + format);
        try (FileInputStream in = new FileInputStream(f); OutputStream out = resp.getOutputStream()) {
            in.transferTo(out);
        }
    }
}
