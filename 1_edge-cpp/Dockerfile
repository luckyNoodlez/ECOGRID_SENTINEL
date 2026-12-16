# EcoGrid Sentinel v2.0 - Course 1 edge RTU (Zone 1 / OT VLAN 10)
# Build context: repository root (docker-compose sets context: . and dockerfile: 1_edge-cpp/Dockerfile)
FROM alpine:3.20 AS build
# v2.1: ON = classroom build with the published demo keys; OFF = release build without any key material
ARG ECOGRID_DEV_MODE=ON
RUN apk add --no-cache g++ cmake make
WORKDIR /src
COPY 1_edge-cpp/ 1_edge-cpp/
COPY shared/ shared/
RUN cmake -S 1_edge-cpp -B build -DCMAKE_BUILD_TYPE=Release -DECOGRID_DEV_MODE=${ECOGRID_DEV_MODE} \
 && cmake --build build -j \
 && ./build/test_vectors_cpp shared/test_vectors.json \
 && ./build/sector_sim --self-test \
 && if [ "$ECOGRID_DEV_MODE" = "OFF" ] && grep -q "LINK-DEMO" build/sector_sim; then echo "demo key in release binary" >&2; exit 1; fi

FROM alpine:3.20
RUN apk add --no-cache libstdc++ && adduser -D -H rtu && mkdir -p /var/lib/ecogrid/rtu && chown rtu /var/lib/ecogrid/rtu
COPY --from=build /src/build/sector_sim /usr/local/bin/sector_sim
USER rtu
ENV DMZ_GATEWAY_HOST=10.0.1.254 DMZ_UDP_PORT=5001 DOWNLINK_UDP_PORT=5002 RTU_RATE_HZ=4 RF_NOISE_BER=0.0 \
    RTU_STATE_DIR=/var/lib/ecogrid/rtu
EXPOSE 5002/udp
VOLUME ["/var/lib/ecogrid/rtu"]
ENTRYPOINT ["/usr/local/bin/sector_sim"]
