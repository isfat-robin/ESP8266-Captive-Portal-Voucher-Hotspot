# PlatformIO post-upload action: pulse RTS/DTR so the board leaves the
# bootloader and runs the new firmware.
#
# Some NodeMCU / CH340 boards do not start after esptool's own "Hard resetting
# via RTS pin..." — the SoftAP only comes up after a power cycle. Opening the
# serial port and toggling RTS (reset) with DTR held low releases the chip from
# the bootloader the same way a manual reset does, so the SSID appears right
# after `pio run -t upload` / `-t uploadfs` without touching the power cable.
#
# If the board still does not boot (e.g. automatic-reset circuit missing),
# press RST / power-cycle manually — firmware is already written at that point.

Import("env")
import time

try:
    import serial
except Exception:  # pragma: no cover - pyserial ships with PlatformIO
    serial = None


def _pulse_reset(source, target, env):
    if serial is None:
        print("[reset] pyserial not available — please power-cycle the board")
        return
    port = env.subst("$UPLOAD_PORT") or "COM6"
    try:
        # Give esptool time to finish closing the port and the chip time to
        # settle after its own reset attempt before we pulse RTS.
        time.sleep(1.2)
        ser = serial.Serial()
        ser.port = port
        ser.baudrate = 115200
        ser.timeout = 0.2
        ser.dtr = False
        ser.rts = False
        ser.open()
        # Pulse RTS several times over a few seconds. If the FLASH button
        # (GPIO0) is still held when the first pulse fires, the chip re-enters
        # the bootloader; once the button is released the next pulse boots the
        # firmware normally, so no power cycle is needed.
        print("[reset] release FLASH button if still held - pulsing RTS on %s" % port)
        for _ in range(5):
            ser.dtr = False
            ser.rts = True
            time.sleep(0.15)
            ser.rts = False
            ser.dtr = False
            time.sleep(1.0)
        ser.close()
        print("[reset] RTS pulses sent on %s - board should be booting" % port)
    except Exception as e:
        print("[reset] could not pulse RTS on %s: %s" % (port, e))


# Delay the hook slightly so it runs after esptool's own post-upload reset.
env.AddPostAction("upload", _pulse_reset)
env.AddPostAction("uploadfs", _pulse_reset)
