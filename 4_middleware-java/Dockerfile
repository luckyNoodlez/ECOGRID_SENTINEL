# EcoGrid Sentinel v2.0 - DMZ Gateway image (Java 17).
# Build context = repository root (the gateway needs the XML SSOT, the golden vectors and the NOC web files):
#   docker build -f 4_middleware-java/Dockerfile -t ecogrid/gateway:2.0 .
# The build fails if the offline self-test (358 checks in v2.1) does not pass.

# ---------------------------------------------------------------- build stage
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY 4_middleware-java/pom.xml 4_middleware-java/pom.xml
RUN mvn -q -B -f 4_middleware-java/pom.xml dependency:go-offline
COPY 4_middleware-java/src 4_middleware-java/src
COPY shared shared
COPY 5_database-sql-xml/xml 5_database-sql-xml/xml
COPY 6_noc-web 6_noc-web
RUN mvn -q -B -f 4_middleware-java/pom.xml verify

# ---------------------------------------------------------------- runtime stage
FROM eclipse-temurin:17-jre-alpine
RUN apk add --no-cache wget \
 && addgroup -S ecogrid && adduser -S -G ecogrid -h /opt/ecogrid ecogrid \
 && mkdir -p /var/lib/ecogrid/gateway && chown -R ecogrid:ecogrid /var/lib/ecogrid
WORKDIR /opt/ecogrid
COPY --from=build /src/4_middleware-java/target/ecogrid-gateway.jar gateway/ecogrid-gateway.jar
COPY --from=build /src/4_middleware-java/target/lib gateway/lib
COPY --from=build /src/5_database-sql-xml/xml 5_database-sql-xml/xml
COPY --from=build /src/shared shared
COPY --from=build /src/6_noc-web 6_noc-web

ENV ECOGRID_HOME=/opt/ecogrid \
    ECOGRID_STATE_DIR=/var/lib/ecogrid/gateway \
    GATEWAY_UDP_PORT=5001 \
    HTTP_PORT=8443 \
    RTU_HOST=10.0.1.10 \
    RTU_DOWNLINK_PORT=5002 \
    JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=60 -XX:+ExitOnOutOfMemoryError"

USER ecogrid
VOLUME ["/var/lib/ecogrid/gateway"]
EXPOSE 5001/udp 8443/tcp
# plain HTTP in lab mode, HTTPS (self-signed lab CA) when ECOGRID_TLS_KEYSTORE is set
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD if [ -n "$ECOGRID_TLS_KEYSTORE" ]; then wget -q --no-check-certificate -O /dev/null https://127.0.0.1:8443/api/health; \
      else wget -q -O /dev/null http://127.0.0.1:8443/api/health; fi || exit 1
ENTRYPOINT ["java", "-jar", "/opt/ecogrid/gateway/ecogrid-gateway.jar"]
