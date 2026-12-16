package com.ecogrid.config;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Loads the XML single source of truth (5_database-sql-xml/xml/campus_microgrid.xml) and validates it against
 * microgrid_schema.xsd with the JDK's built-in XSD 1.0 validator before the gateway accepts a single frame.
 * External entities and DTDs are disabled (XXE hardening).
 */
public final class Topology {
    public static final String NS = "urn:ecogrid:sentinel:v2";

    public record Node(int id, String code, String sector, String name, String state, String zone, String ipv4, String ipv6,
                       double capacity, String unit, double maxTempC, double minSocPct, double maxDodPct,
                       double maxPm25, double maxTdsPpm, boolean locked) {
        public boolean maintenance() { return "MAINTENANCE".equals(state); }
    }

    public record Zone(String id, String role, int vlan, String ipv4Cidr, String ipv6Cidr, String level) { }

    private final List<Node> nodes;
    private final List<Zone> zones;
    private final String systemName;
    private final Path source;

    private Topology(List<Node> nodes, List<Zone> zones, String systemName, Path source) {
        this.nodes = Collections.unmodifiableList(nodes);
        this.zones = Collections.unmodifiableList(zones);
        this.systemName = systemName;
        this.source = source;
    }

    public List<Node> nodes() { return nodes; }
    public List<Zone> zones() { return zones; }
    public Node node(int id) { return nodes.get(id); }
    public String systemName() { return systemName; }
    public Path source() { return source; }

    public Node byCode(String code) {
        for (Node n : nodes) if (n.code().equalsIgnoreCase(code)) return n;
        return null;
    }

    public static Topology load(Path xml, Path xsd) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setNamespaceAware(true);
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setFeature("http://xml.org/sax/features/external-general-entities", false);
        f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        f.setXIncludeAware(false);
        f.setExpandEntityReferences(false);
        DocumentBuilder b = f.newDocumentBuilder();
        b.setErrorHandler(new org.xml.sax.helpers.DefaultHandler() {
            @Override
            public void error(org.xml.sax.SAXParseException e) throws org.xml.sax.SAXException { throw e; }

            @Override
            public void fatalError(org.xml.sax.SAXParseException e) throws org.xml.sax.SAXException { throw e; }
        });
        Document doc = b.parse(xml.toFile());
        if (xsd != null && Files.exists(xsd)) {
            SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
            sf.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            sf.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "file");
            Schema schema = sf.newSchema(xsd.toFile());
            schema.newValidator().validate(new DOMSource(doc));
        }
        Element root = doc.getDocumentElement();
        String system = text(root, "SystemName");
        List<Zone> zones = new ArrayList<>();
        NodeList zl = root.getElementsByTagNameNS(NS, "Zone");
        for (int i = 0; i < zl.getLength(); i++) {
            Element z = (Element) zl.item(i);
            zones.add(new Zone(z.getAttribute("id"), z.getAttribute("role"), Integer.parseInt(z.getAttribute("vlan")),
                    z.getAttribute("ipv4Cidr"), z.getAttribute("ipv6Cidr"), z.getAttribute("iec62443Level")));
        }
        Node[] nodes = new Node[12];
        NodeList nl = root.getElementsByTagNameNS(NS, "Node");
        for (int i = 0; i < nl.getLength(); i++) {
            Element n = (Element) nl.item(i);
            Element lim = (Element) n.getElementsByTagNameNS(NS, "SafetyLimits").item(0);
            int id = Integer.parseInt(n.getAttribute("numericId"));
            nodes[id] = new Node(id, n.getAttribute("code"), n.getAttribute("sector"), text(n, "DisplayName"),
                    n.getAttribute("state"), n.getAttribute("zoneRef"), n.getAttribute("ipAddress"), n.getAttribute("ipv6Address"),
                    Double.parseDouble(text(n, "CapacityValue")), text(n, "CapacityUnit"),
                    dbl(lim, "maxTempC"), dbl(lim, "minSoCPercent"), dbl(lim, "maxDoDPercent"),
                    dbl(lim, "maxPm25UgM3"), dbl(lim, "maxTdsPpm"), Boolean.parseBoolean(lim.getAttribute("edgeInterlockLocked")));
        }
        List<Node> list = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            if (nodes[i] == null) throw new IOException("node " + i + " missing from " + xml);
            list.add(nodes[i]);
        }
        return new Topology(list, zones, system, xml);
    }

    private static String text(Element e, String tag) {
        NodeList l = e.getElementsByTagNameNS(NS, tag);
        return l.getLength() == 0 ? "" : l.item(0).getTextContent().trim();
    }

    private static double dbl(Element e, String attr) {
        String v = e.getAttribute(attr);
        return v == null || v.isEmpty() ? Double.NaN : Double.parseDouble(v);
    }

    /** Walks up from the working directory to find the repository root (the folder holding 5_database-sql-xml). */
    public static Path findRepoRoot() {
        String env = System.getenv("ECOGRID_HOME");
        if (env != null && !env.isBlank()) return Path.of(env).toAbsolutePath();
        Path p = Path.of("").toAbsolutePath();
        for (int i = 0; i < 6 && p != null; i++, p = p.getParent()) {
            if (Files.exists(p.resolve("5_database-sql-xml/xml/campus_microgrid.xml"))) return p;
        }
        return Path.of("").toAbsolutePath();
    }
}
