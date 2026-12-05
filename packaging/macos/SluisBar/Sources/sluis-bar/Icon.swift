import AppKit

/// The menu bar icon: docs/favicon.svg, a canal lock (two pounds at different
/// water levels, a gate between them), drawn in code so the bare binary needs no
/// resource bundle. In colour while the proxy runs, in greys when it does not.
func sluisIcon(running: Bool, size: CGFloat = 18) -> NSImage {
    func hex(_ value: UInt32, alpha: CGFloat = 1) -> NSColor {
        NSColor(
            srgbRed: CGFloat((value >> 16) & 0xff) / 255,
            green: CGFloat((value >> 8) & 0xff) / 255,
            blue: CGFloat(value & 0xff) / 255, alpha: alpha)
    }
    let ground = running ? hex(0x0f2a43) : hex(0x4b5563)
    let high = running ? hex(0x38bdf8) : hex(0x9ca3af)
    let low = running ? hex(0x0ea5e9, alpha: 0.75) : hex(0x6b7280, alpha: 0.75)
    let gate = running ? hex(0xf8fafc) : hex(0xe5e7eb)
    let cap = running ? hex(0xe2e8f0) : hex(0xd1d5db)

    // Flipped, so the favicon's coordinates (64 units, y down) apply as they are.
    let image = NSImage(size: NSSize(width: size, height: size), flipped: true) { _ in
        let scale = NSAffineTransform()
        scale.scale(by: size / 64)
        scale.concat()

        NSBezierPath(roundedRect: NSRect(x: 0, y: 0, width: 64, height: 64), xRadius: 14, yRadius: 14)
            .addClip()
        ground.setFill()
        NSRect(x: 0, y: 0, width: 64, height: 64).fill()

        func pound(from start: NSPoint, to end: NSPoint, color: NSColor, left: CGFloat) {
            // Two quadratic waves along the top; `quad` raises each to a cubic.
            let path = NSBezierPath()
            path.move(to: NSPoint(x: left, y: start.y))
            func quad(_ from: NSPoint, _ control: NSPoint, _ to: NSPoint) {
                path.curve(
                    to: to,
                    controlPoint1: NSPoint(
                        x: from.x + 2 / 3 * (control.x - from.x),
                        y: from.y + 2 / 3 * (control.y - from.y)),
                    controlPoint2: NSPoint(
                        x: to.x + 2 / 3 * (control.x - to.x),
                        y: to.y + 2 / 3 * (control.y - to.y)))
            }
            let first = NSPoint(x: left + 16, y: start.y)
            quad(NSPoint(x: left, y: start.y), NSPoint(x: left + 8, y: start.y - 4), first)
            quad(first, NSPoint(x: left + 24, y: start.y + 4), end)
            path.line(to: NSPoint(x: end.x, y: 64))
            path.line(to: NSPoint(x: left, y: 64))
            path.close()
            color.setFill()
            path.fill()
        }
        // The upper pound: high water. The lower pound: low water.
        pound(from: NSPoint(x: 0, y: 24), to: NSPoint(x: 32, y: 24), color: high, left: 0)
        pound(from: NSPoint(x: 32, y: 40), to: NSPoint(x: 64, y: 40), color: low, left: 32)

        gate.setFill()
        NSRect(x: 28, y: 12, width: 8, height: 52).fill()
        cap.setFill()
        NSRect(x: 28, y: 12, width: 8, height: 5).fill()
        ground.setStroke()
        let rungs = NSBezierPath()
        rungs.lineWidth = 2
        for y in [30, 44, 58] as [CGFloat] {
            rungs.move(to: NSPoint(x: 28, y: y))
            rungs.line(to: NSPoint(x: 36, y: y))
        }
        rungs.stroke()
        return true
    }
    image.isTemplate = false
    image.accessibilityDescription = running ? "sluis proxy running" : "sluis proxy not running"
    return image
}
