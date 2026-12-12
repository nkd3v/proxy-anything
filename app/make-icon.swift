// Draws the app icon: many lines merging into one. Usage: make-icon <iconset dir>
import AppKit

let dir = CommandLine.arguments[1]
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let px = points * scale
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8,
                                   samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                   colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        let t = NSAffineTransform()
        t.scale(by: CGFloat(px) / 1024)
        t.concat()
        let tile = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185)
        NSGradient(starting: NSColor(red: 0.10, green: 0.48, blue: 0.50, alpha: 1),
                   ending: NSColor(red: 0.04, green: 0.22, blue: 0.29, alpha: 1))!.draw(in: tile, angle: -90)
        for (i, y) in [CGFloat(752), 632, 392, 272].enumerated() {
            let p = NSBezierPath()
            p.lineWidth = 44
            p.lineCapStyle = .round
            p.move(to: NSPoint(x: 230, y: y))
            p.curve(to: NSPoint(x: 600, y: 512), controlPoint1: NSPoint(x: 430, y: y), controlPoint2: NSPoint(x: 400, y: 512))
            NSColor(white: 1, alpha: i == 0 || i == 3 ? 0.45 : 0.7).setStroke()
            p.stroke()
        }
        let main = NSBezierPath()
        main.lineWidth = 64
        main.lineCapStyle = .round
        main.lineJoinStyle = .round
        main.move(to: NSPoint(x: 230, y: 512))
        main.line(to: NSPoint(x: 780, y: 512))
        main.move(to: NSPoint(x: 660, y: 632))
        main.line(to: NSPoint(x: 784, y: 512))
        main.line(to: NSPoint(x: 660, y: 392))
        NSColor(red: 1, green: 0.80, blue: 0.36, alpha: 1).setStroke()
        main.stroke()
        let name = "icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"
        try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: dir).appendingPathComponent(name))
    }
}
