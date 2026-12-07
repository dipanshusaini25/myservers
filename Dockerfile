# Phase 0 prototype: a virtual Linux desktop streamed to the browser.
# Everything lives in this one container so the host server is left untouched.
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8

RUN apt-get update && apt-get install -y --no-install-recommends \
        xvfb xserver-xorg-core xserver-xorg-video-dummy \
        x11-utils x11-xserver-utils xdotool xclip dbus-x11 \
        xfce4 xfce4-terminal xterm thunar mousepad adwaita-icon-theme \
        chromium fonts-dejavu-core fonts-noto-color-emoji \
        gstreamer1.0-tools gstreamer1.0-plugins-base gstreamer1.0-plugins-good \
        gstreamer1.0-plugins-ugly gstreamer1.0-plugins-bad gstreamer1.0-x gstreamer1.0-nice \
        python3 python3-gi gir1.2-gstreamer-1.0 gir1.2-gst-plugins-base-1.0 gir1.2-gst-plugins-bad-1.0 \
        python3-aiohttp python3-xlib \
        ca-certificates procps qrencode \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Chromium's own sandbox needs kernel features Docker blocks by default.
# PROTOTYPE ONLY: replace with a proper sandbox profile before real users.
RUN echo 'export CHROMIUM_FLAGS="$CHROMIUM_FLAGS --no-sandbox --disable-dev-shm-usage --password-store=basic"' \
        > /etc/chromium.d/workspace-flags

RUN useradd --create-home --shell /bin/bash ws \
    && mkdir -p /home/ws/Inbox /home/ws/Desktop /tmp/.X11-unix \
    && ln -s /home/ws/Inbox /home/ws/Desktop/Inbox \
    && chmod 1777 /tmp/.X11-unix \
    && chown -R ws:ws /home/ws

COPY xorg-dummy.conf /etc/X11/xorg-dummy.conf
COPY agent /opt/agent
COPY start.sh /opt/start.sh
RUN chmod +x /opt/start.sh

USER ws
WORKDIR /home/ws
EXPOSE 8090
CMD ["/opt/start.sh"]
