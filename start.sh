#!/bin/bash
# Starts the virtual screen, the Xfce desktop, then the streaming agent.
set -u
export DISPLAY=:1 HOME=/home/ws USER=ws

mkdir -p "$HOME/Inbox" "$HOME/.config/xfce4/xfconf/xfce-perchannel-xml"

# Skip Xfce's "first start" panel question by giving it the default panel.
PANEL="$HOME/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-panel.xml"
[ -f "$PANEL" ] || cp /etc/xdg/xfce4/panel/default.xml "$PANEL"
[ -e "$HOME/Desktop/Inbox" ] || ln -s "$HOME/Inbox" "$HOME/Desktop/Inbox"

# Default apps. xterm is the terminal because it draws a key press in ~1 ms; the GTK
# terminal batches screen updates and took ~27 ms longer per key in our measurements.
cat > "$HOME/.config/xfce4/helpers.rc" <<'EOF'
WebBrowser=chromium
TerminalEmulator=xterm
EOF
cat > "$HOME/.Xresources" <<'EOF'
XTerm*faceName: DejaVu Sans Mono
XTerm*faceSize: 11
XTerm*background: #1e1f22
XTerm*foreground: #e6e6e6
XTerm*cursorColor: #8fb6ff
XTerm*scrollBar: false
XTerm*saveLines: 5000
XTerm*selectToClipboard: true
XTerm*internalBorder: 6
EOF

rm -f /tmp/.X1-lock /tmp/.X11-unix/X1
# Xorg with the dummy driver (not Xvfb): it can change resolution at runtime, so a phone
# gets a portrait screen of its own shape and a PC a landscape one. Falls back to Xvfb.
if [ -x /usr/lib/xorg/Xorg ] && [ -f /etc/X11/xorg-dummy.conf ]; then
    /usr/lib/xorg/Xorg :1 -config xorg-dummy.conf -noreset -nolisten tcp -dpi 96 \
        -logfile /tmp/Xorg.log >/dev/null 2>&1 &
else
    Xvfb :1 -screen 0 "${WIDTH:-1280}x${HEIGHT:-720}x24" -nolisten tcp -dpi 96 &
fi

for _ in $(seq 1 100); do
    xdpyinfo >/dev/null 2>&1 && break
    sleep 0.1
done
xrdb -merge "$HOME/.Xresources"

# One session bus shared by the desktop and the settings below.
eval "$(dbus-launch --sh-syntax)"
startxfce4 >/tmp/xfce.log 2>&1 &

# Turn the window compositor off: it redraws the screen on its own timer, which added
# ~18 ms to every click in our measurements. Retries until the settings daemon is up.
(
    for _ in $(seq 1 60); do
        xfconf-query -c xfwm4 -p /general/use_compositing -s false 2>/dev/null && break
        xfconf-query -c xfwm4 -p /general/use_compositing -n -t bool -s false 2>/dev/null && break
        sleep 1
    done
) &

# Linked to an account in the app: keep this workspace reachable through the hub.
[ -n "${HUB_URL:-}" ] && python3 -u /opt/agent/connector.py &

exec python3 -u /opt/agent/server.py
