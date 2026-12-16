# Course 5 - XPath auditing queries for `campus_microgrid.xml`

The manifest lives in the namespace `urn:ecogrid:sentinel:v2`. Every query below binds it to the prefix
`eg`. Queries marked **XPath 1.0** run in any processor (browser `document.evaluate`, .NET `XPathNavigator`,
`xmllint --xpath`, Java `javax.xml.xpath`). Queries marked **XPath 2.0** need a 2.0 processor (Saxon,
Python `elementpath`, BaseX).

All 20 queries are executed and checked against their expected result by:

```bash
python tools/verify_xpath.py          # exit code 1 if any result differs
```

The `(: expect: ... :)` line inside each block is what the checker compares against (XPath comments use
`(: ... :)`).

## A. Inventory and capacity

**Q1 (XPath 1.0)** How many field nodes does the manifest declare?

```xpath
(: expect: 12 :)
count(/eg:EcoGridTopology/eg:Nodes/eg:Node)
```

**Q2 (XPath 1.0)** Total installed PV capacity in kWp (must equal `Metadata/TotalSolarKwp`).

```xpath
(: expect: 540 :)
sum(//eg:Node[@sector = 'SOLAR_BANK']/eg:CapacityValue)
```

**Q3 (XPath 1.0)** Total battery energy in kWh.

```xpath
(: expect: 1000 :)
sum(//eg:Node[@sector = 'BATTERY_VAULT']/eg:CapacityValue)
```

**Q4 (XPath 1.0)** Does the per-node solar sum agree with the declared plant total?

```xpath
(: expect: true :)
sum(//eg:Node[@sector = 'SOLAR_BANK']/eg:CapacityValue) = number(/eg:EcoGridTopology/eg:Metadata/eg:TotalSolarKwp)
```

**Q5 (XPath 1.0)** Combined filtration load of all bays that are currently able to run (ACTIVE).

```xpath
(: expect: 360 :)
sum(//eg:Node[@sector = 'FILTRATION_BAY' and @state = 'ACTIVE']/eg:CapacityValue)
```

## B. Safety and lock-out/tag-out (LOTO)

**Q6 (XPath 2.0)** Which nodes are locked out at the edge interlock?

```xpath
(: expect: F2 :)
string-join(//eg:Node[eg:SafetyLimits/@edgeInterlockLocked = 'true']/@code, ',')
```

**Q7 (XPath 1.0)** Is F2 (wire node id 9) both in MAINTENANCE and locked?

```xpath
(: expect: true :)
//eg:Node[@numericId = 9]/@state = 'MAINTENANCE' and //eg:Node[@numericId = 9]/eg:SafetyLimits/@edgeInterlockLocked = 'true'
```

**Q8 (XPath 2.0)** Every battery's SoC floor and DoD ceiling must be complementary (20 % + 80 % = 100 %).

```xpath
(: expect: true :)
every $s in //eg:Node[@sector = 'BATTERY_VAULT']/eg:SafetyLimits satisfies number($s/@minSoCPercent) + number($s/@maxDoDPercent) = 100
```

**Q9 (XPath 2.0)** SoC floor per battery, as an audit line.

```xpath
(: expect: B1=20.0 B2=20.0 B3=20.0 B4=20.0 :)
string-join(for $n in //eg:Node[@sector = 'BATTERY_VAULT'] return concat($n/@code, '=', $n/eg:SafetyLimits/@minSoCPercent), ' ')
```

**Q10 (XPath 2.0)** Highest temperature trip point anywhere in the plant (the PV strings, 68 °C).

```xpath
(: expect: 68 :)
max(//eg:SafetyLimits/@maxTempC/number(.))
```

**Q11 (XPath 1.0)** Any filtration bay without a PM2.5 or TDS limit? (Must be none.)

```xpath
(: expect: 0 :)
count(//eg:Node[@sector = 'FILTRATION_BAY'][not(eg:SafetyLimits/@maxPm25UgM3) or not(eg:SafetyLimits/@maxTdsPpm)])
```

**Q12 (XPath 2.0)** Distinct PM2.5 limits used by the filtration bays.

```xpath
(: expect: 180.0 :)
string-join(distinct-values(//eg:Node[@sector = 'FILTRATION_BAY']/eg:SafetyLimits/@maxPm25UgM3), ',')
```

**Q13 (XPath 1.0)** Nodes that are not ACTIVE (operations hand-over list).

```xpath
(: expect: F2 :)
string(//eg:Node[@state != 'ACTIVE']/@code)
```

## C. Network and IEC 62443 zoning

**Q14 (XPath 2.0)** Zones at security level SL-3.

```xpath
(: expect: ZONE_OT,ZONE_DMZ :)
string-join(//eg:Zone[@iec62443Level = 'SL-3']/@id, ',')
```

**Q15 (XPath 1.0)** VLAN of the DMZ.

```xpath
(: expect: 20 :)
string(//eg:Zone[@id = 'ZONE_DMZ']/@vlan)
```

**Q16 (XPath 2.0)** Does every node's `zoneRef` resolve to a declared zone? (The XSD `keyref` enforces the
same rule at validation time.)

```xpath
(: expect: true :)
every $n in //eg:Node satisfies exists(//eg:Zone[@id = $n/@zoneRef])
```

**Q17 (XPath 2.0)** Are all field RTU IPv4 addresses inside `10.0.1.0/24` and all IPv6 addresses inside
`fd00:ec0:1::/64`?

```xpath
(: expect: true :)
every $n in //eg:Node[@zoneRef = 'ZONE_OT'] satisfies (starts-with($n/@ipAddress, '10.0.1.') and starts-with($n/@ipv6Address, 'fd00:ec0:1::'))
```

**Q18 (XPath 1.0)** IPv6 ULA address of battery B3.

```xpath
(: expect: fd00:ec0:1::23 :)
string(//eg:Node[@code = 'B3']/@ipv6Address)
```

## D. Data quality

**Q19 (XPath 2.0)** Are node codes unique? (Also an `xs:unique` constraint in the XSD.)

```xpath
(: expect: true :)
count(//eg:Node) = count(distinct-values(//eg:Node/@code))
```

**Q20 (XPath 2.0)** Wire node ids must be exactly 0..11 with no gaps.

```xpath
(: expect: true :)
deep-equal(for $n in //eg:Node return xs:integer($n/@numericId), 0 to 11)
```

## Using the queries elsewhere

* **Browser (XPath 1.0)**: `document.evaluate(q, xmlDoc, p => p === 'eg' ? 'urn:ecogrid:sentinel:v2' : null, XPathResult.ANY_TYPE, null)`
* **PowerShell / .NET**: `Select-Xml -Path campus_microgrid.xml -Namespace @{eg='urn:ecogrid:sentinel:v2'} -XPath "//eg:Node[@code='F2']"`
* **Java**: `XPathFactory.newInstance().newXPath()` with a `NamespaceContext` mapping `eg`; the gateway's
  `Topology` loader validates the same file with `javax.xml.validation` at start-up.
* **PostgreSQL**: `SELECT xpath('//eg:Node[@code="F2"]/@state', doc, ARRAY[ARRAY['eg','urn:ecogrid:sentinel:v2']])`
  (PostgreSQL's built-in `xpath()` is XPath 1.0).
