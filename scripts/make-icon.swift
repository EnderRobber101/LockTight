// Draws LockTight's app icon (a padlock on a blue squircle) and writes app/Resources/AppIcon.icns.
// Run from the project folder:  swift scripts/make-icon.swift
import AppKit

func draw(_ px: Int) -> Data {
    let s = CGFloat(px)
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let ctx = NSGraphicsContext.current!.cgContext

    // Background: macOS icon grid (824/1024 content, rounded corners), dark blue to teal.
    let inset = s * 100 / 1024
    let bg = CGRect(x: inset, y: inset, width: s - 2 * inset, height: s - 2 * inset)
    let bgPath = CGPath(roundedRect: bg, cornerWidth: bg.width * 0.225, cornerHeight: bg.width * 0.225,
                        transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -s * 0.01), blur: s * 0.02,
                  color: NSColor.black.withAlphaComponent(0.35).cgColor)
    ctx.addPath(bgPath)
    ctx.setFillColor(NSColor.black.cgColor)
    ctx.fillPath()
    ctx.restoreGState()
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()
    let grad = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(),
                          colors: [NSColor(red: 0.05, green: 0.16, blue: 0.38, alpha: 1).cgColor,
                                   NSColor(red: 0.06, green: 0.47, blue: 0.62, alpha: 1).cgColor] as CFArray,
                          locations: [0, 1])!
    ctx.drawLinearGradient(grad, start: CGPoint(x: 0, y: bg.maxY), end: CGPoint(x: 0, y: bg.minY), options: [])
    ctx.restoreGState()

    // Padlock: shackle (thick arc) and body (rounded rectangle) with a keyhole.
    let cx = s / 2
    let bodyW = s * 0.42, bodyH = s * 0.32
    let body = CGRect(x: cx - bodyW / 2, y: s * 0.24, width: bodyW, height: bodyH)
    let shackleR = bodyW * 0.30
    let shackleW = s * 0.065
    ctx.setStrokeColor(NSColor(white: 0.93, alpha: 1).cgColor)
    ctx.setLineWidth(shackleW)
    ctx.setLineCap(.butt)
    let topY = body.maxY + s * 0.10
    ctx.move(to: CGPoint(x: cx - shackleR, y: body.maxY - shackleW))
    ctx.addLine(to: CGPoint(x: cx - shackleR, y: topY))
    ctx.addArc(center: CGPoint(x: cx, y: topY), radius: shackleR, startAngle: .pi, endAngle: 0, clockwise: true)
    ctx.addLine(to: CGPoint(x: cx + shackleR, y: body.maxY - shackleW))
    ctx.strokePath()

    let bodyPath = CGPath(roundedRect: body, cornerWidth: s * 0.05, cornerHeight: s * 0.05, transform: nil)
    ctx.addPath(bodyPath)
    let bodyGrad = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(),
                              colors: [NSColor(white: 1.0, alpha: 1).cgColor,
                                       NSColor(white: 0.82, alpha: 1).cgColor] as CFArray,
                              locations: [0, 1])!
    ctx.saveGState()
    ctx.clip()
    ctx.drawLinearGradient(bodyGrad, start: CGPoint(x: 0, y: body.maxY), end: CGPoint(x: 0, y: body.minY), options: [])
    ctx.restoreGState()

    // Keyhole.
    let keyColor = NSColor(red: 0.05, green: 0.2, blue: 0.42, alpha: 1).cgColor
    ctx.setFillColor(keyColor)
    let kr = s * 0.035
    let kc = CGPoint(x: cx, y: body.midY + s * 0.025)
    ctx.fillEllipse(in: CGRect(x: kc.x - kr, y: kc.y - kr, width: 2 * kr, height: 2 * kr))
    ctx.move(to: CGPoint(x: kc.x - kr * 0.55, y: kc.y))
    ctx.addLine(to: CGPoint(x: kc.x + kr * 0.55, y: kc.y))
    ctx.addLine(to: CGPoint(x: kc.x + kr * 0.8, y: body.minY + s * 0.06))
    ctx.addLine(to: CGPoint(x: kc.x - kr * 0.8, y: body.minY + s * 0.06))
    ctx.closePath()
    ctx.fillPath()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let fm = FileManager.default
let out = URL(fileURLWithPath: "app/Resources")
let set = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("AppIcon-\(getpid()).iconset")
try? fm.removeItem(at: set)
try fm.createDirectory(at: set, withIntermediateDirectories: true)
for base in [16, 32, 128, 256, 512] {
    try draw(base).write(to: set.appendingPathComponent("icon_\(base)x\(base).png"))
    try draw(base * 2).write(to: set.appendingPathComponent("icon_\(base)x\(base)@2x.png"))
}
try fm.createDirectory(at: out, withIntermediateDirectories: true)
let p = Process()
p.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
p.arguments = ["-c", "icns", set.path, "-o", out.appendingPathComponent("AppIcon.icns").path]
try p.run()
p.waitUntilExit()
try? draw(1024).write(to: URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("locktight-icon-preview.png"))
try? fm.removeItem(at: set)
guard p.terminationStatus == 0 else { fatalError("iconutil failed") }
print("Wrote app/Resources/AppIcon.icns")
