from ubuntu:latest

RUN apt update && \
    apt install -yy -qq \
    cmake \
    libgmp-dev \
    libssl-dev \
    xsltproc \
    build-essential

RUN mkdir -p /src /out

WORKDIR /src

ADD . /src

WORKDIR /src/prevworks/raptor/Debug
RUN make raptor
RUN cp raptor /out

WORKDIR /src/prevworks/Calamari-and-Falafl
RUN make test_rs_iso test_rs_lat
RUN cp test_rs_iso /out/calamari-falafl-test_rs_iso
RUN cp test_rs_lat /out/calamari-falafl-test_rs_lat

WORKDIR /src/RS-falcon
RUN make speed
RUN cp speed /out/rs-falcon-speed

WORKDIR /src/RS-MAYO
RUN rm -rf build && \
    mkdir build && \
    cd build && \
    cmake -DMAYO_BUILD_TYPE=ref -DENABLE_AESNI=OFF .. && \
    make
RUN cp build/test/mayo_bench /out/mayo_bench

WORKDIR /out
