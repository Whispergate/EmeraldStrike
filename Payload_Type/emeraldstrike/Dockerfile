FROM itsafeaturemythic/mythic_python_dotnet:latest

# P5 v4 container hardening: requirements.txt pins mythic_container==0.2.11rc5
# (verified against the installed-package API on the host, py3 venv smoke test).
# This bullseye-based image still resolves the pinned set fine; if the pin is
# ever bumped to a mythic_container requiring py3.11+ (or pydantic v2 wheels
# unsupported on bullseye's python), move to a newer base image first rather
# than building blind.

# Fix old Debian sources so apt works again (Thanks https://github.com/r3dc4t0x00/)
RUN rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null || true && \
    printf '%s\n' \
      'deb [check-valid-until=no] https://archive.debian.org/debian bullseye main contrib non-free' \
      'deb [check-valid-until=no] https://archive.debian.org/debian bullseye-updates main contrib non-free' \
      'deb [check-valid-until=no] https://archive.debian.org/debian-security bullseye-security main contrib non-free' \
      > /etc/apt/sources.list

RUN apt-get clean
RUN dpkg --add-architecture i386

RUN apt-get update \
    && apt-get install -y --no-install-recommends --allow-downgrades \
        ccache clang gcc gcc-multilib nasm \
        mingw-w64 g++-mingw-w64-x86-64 g++-mingw-w64-i686 \
        binutils-mingw-w64 make \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN pip3 install -r /tmp/requirements.txt

ENV CCACHE_DIR=/var/cache/ccache
ENV CCACHE_MAXSIZE=500M

COPY [".", "/Mythic"]

WORKDIR /Mythic/

RUN mkdir -p emeraldstrike/agent_code/bin/obj

CMD ["python3", "main.py"]
