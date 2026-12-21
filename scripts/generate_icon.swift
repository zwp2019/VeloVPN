import AppKit
import CoreGraphics

let args = CommandLine.arguments
let outDir = args.count > 1 ? args[1] : "build/AppIcon.iconset"
let fm = FileManager.default
try? fm.removeItem(atPath: outDir)
try fm.createDirectory(atPath: outDir, withIntermediateDirectories: true)

func renderIconImage(pixelSize: Int) -> NSBitmapImageRep {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixelSize,
        pixelsHigh: pixelSize,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    rep.size = NSSize(width: pixelSize, height: pixelSize)

    NSGraphicsContext.saveGraphicsState()
    let ctx = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.current = ctx
    let cg = ctx.cgContext

    let s = CGFloat(pixelSize)
    cg.clear(CGRect(x: 0, y: 0, width: s, height: s))
    cg.setAllowsAntialiasing(true)
    cg.setShouldAntialias(true)

    // macOS standard icon body (~80% inside 1024 canvas with soft drop shadow)
    let margin = s * 0.095
    let bodyRect = CGRect(x: margin, y: margin, width: s - margin * 2, height: s - margin * 2)
    let cornerRadius = bodyRect.width * 0.225
    let squirclePath = CGPath(
        roundedRect: bodyRect,
        cornerWidth: cornerRadius,
        cornerHeight: cornerRadius,
        transform: nil
    )

    // Outer shadow
    cg.saveGState()
    cg.setShadow(
        offset: CGSize(width: 0, height: -s * 0.02),
        blur: s * 0.045,
        color: CGColor(red: 0.02, green: 0.05, blue: 0.14, alpha: 0.42)
    )
    cg.addPath(squirclePath)
    cg.setFillColor(CGColor(red: 0.05, green: 0.11, blue: 0.25, alpha: 1.0))
    cg.fillPath()
    cg.restoreGState()

    // Clip to squircle for background gradients & highlights
    cg.saveGState()
    cg.addPath(squirclePath)
    cg.clip()

    let colorSpace = CGColorSpaceCreateDeviceRGB()

    // Deep navy -> electric cobalt -> teal gradient
    let bgColors = [
        CGColor(red: 0.04, green: 0.09, blue: 0.22, alpha: 1.0),
        CGColor(red: 0.07, green: 0.23, blue: 0.56, alpha: 1.0),
        CGColor(red: 0.06, green: 0.55, blue: 0.72, alpha: 1.0)
    ] as CFArray
    let bgGrad = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 0.58, 1.0])!
    cg.drawLinearGradient(
        bgGrad,
        start: CGPoint(x: bodyRect.minX, y: bodyRect.minY),
        end: CGPoint(x: bodyRect.maxX, y: bodyRect.maxY),
        options: []
    )

    // Soft cyan radial glow behind shield
    let glowColors = [
        CGColor(red: 0.24, green: 0.88, blue: 1.0, alpha: 0.48),
        CGColor(red: 0.12, green: 0.52, blue: 0.96, alpha: 0.16),
        CGColor(red: 0.0, green: 0.2, blue: 0.5, alpha: 0.0)
    ] as CFArray
    let glowGrad = CGGradient(colorsSpace: colorSpace, colors: glowColors, locations: [0.0, 0.45, 1.0])!
    let center = CGPoint(x: s * 0.5, y: s * 0.54)
    cg.drawRadialGradient(
        glowGrad,
        startCenter: center, startRadius: 0,
        endCenter: center, endRadius: s * 0.42,
        options: []
    )

    // Subtle concentric encrypted-tunnel rings
    cg.saveGState()
    cg.setStrokeColor(CGColor(red: 0.65, green: 0.95, blue: 1.0, alpha: 0.12))
    cg.setLineWidth(max(1.0, s * 0.008))
    for r in [0.27, 0.35, 0.43] {
        let radius = s * CGFloat(r)
        cg.strokeEllipse(in: CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2))
    }
    cg.restoreGState()

    // Inner glass top-left rim highlight
    cg.saveGState()
    cg.addPath(squirclePath)
    cg.setStrokeColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.28))
    cg.setLineWidth(max(1.0, s * 0.014))
    cg.strokePath()
    cg.restoreGState()

    // Shield silhouette helper
    func makeShieldPath(scale: CGFloat) -> CGPath {
        let w = s * 0.48 * scale
        let h = s * 0.56 * scale
        let cx = s * 0.5
        let topY = s * 0.5 + h * 0.50
        let midY = s * 0.5 - h * 0.02
        let botY = s * 0.5 - h * 0.50

        let p = CGMutablePath()
        p.move(to: CGPoint(x: cx, y: topY))
        p.addCurve(
            to: CGPoint(x: cx + w * 0.50, y: topY - h * 0.14),
            control1: CGPoint(x: cx + w * 0.20, y: topY - h * 0.03),
            control2: CGPoint(x: cx + w * 0.38, y: topY - h * 0.09)
        )
        p.addLine(to: CGPoint(x: cx + w * 0.46, y: midY))
        p.addCurve(
            to: CGPoint(x: cx, y: botY),
            control1: CGPoint(x: cx + w * 0.42, y: botY + h * 0.20),
            control2: CGPoint(x: cx + w * 0.18, y: botY + h * 0.06)
        )
        p.addCurve(
            to: CGPoint(x: cx - w * 0.46, y: midY),
            control1: CGPoint(x: cx - w * 0.18, y: botY + h * 0.06),
            control2: CGPoint(x: cx - w * 0.42, y: botY + h * 0.20)
        )
        p.addLine(to: CGPoint(x: cx - w * 0.50, y: topY - h * 0.14))
        p.addCurve(
            to: CGPoint(x: cx, y: topY),
            control1: CGPoint(x: cx - w * 0.38, y: topY - h * 0.09),
            control2: CGPoint(x: cx - w * 0.20, y: topY - h * 0.03)
        )
        p.closeSubpath()
        return p
    }

    // Translucent outer shield with shadow
    let shieldPath = makeShieldPath(scale: 1.0)
    cg.saveGState()
    cg.setShadow(
        offset: CGSize(width: 0, height: -s * 0.022),
        blur: s * 0.055,
        color: CGColor(red: 0.01, green: 0.08, blue: 0.22, alpha: 0.50)
    )
    cg.addPath(shieldPath)
    cg.setFillColor(CGColor(red: 0.96, green: 0.99, blue: 1.0, alpha: 0.22))
    cg.fillPath()
    cg.restoreGState()

    // Inner bright gradient shield
    let innerShield = makeShieldPath(scale: 0.89)
    cg.saveGState()
    cg.addPath(innerShield)
    cg.clip()
    let shieldColors = [
        CGColor(red: 0.72, green: 0.96, blue: 1.0, alpha: 1.0),
        CGColor(red: 0.98, green: 0.99, blue: 1.0, alpha: 1.0),
        CGColor(red: 0.86, green: 0.94, blue: 1.0, alpha: 0.96)
    ] as CFArray
    let shieldGrad = CGGradient(colorsSpace: colorSpace, colors: shieldColors, locations: [0.0, 0.5, 1.0])!
    cg.drawLinearGradient(
        shieldGrad,
        start: CGPoint(x: s * 0.3, y: s * 0.22),
        end: CGPoint(x: s * 0.7, y: s * 0.78),
        options: []
    )
    cg.restoreGState()

    // Crisp outer border on outer shield
    cg.addPath(shieldPath)
    cg.setStrokeColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.72))
    cg.setLineWidth(max(1.0, s * 0.010))
    cg.strokePath()

    // Stylized "U" tunnel glyph carved into shield
    let uWidth = s * 0.175
    let uTopY = s * 0.615
    let uCurveY = s * 0.455
    let uPath = CGMutablePath()
    uPath.move(to: CGPoint(x: s * 0.5 - uWidth * 0.5, y: uTopY))
    uPath.addLine(to: CGPoint(x: s * 0.5 - uWidth * 0.5, y: uCurveY))
    uPath.addArc(
        center: CGPoint(x: s * 0.5, y: uCurveY),
        radius: uWidth * 0.5,
        startAngle: .pi,
        endAngle: 0,
        clockwise: false
    )
    uPath.addLine(to: CGPoint(x: s * 0.5 + uWidth * 0.5, y: uTopY))

    cg.saveGState()
    cg.addPath(uPath)
    cg.setLineCap(.round)
    cg.setLineJoin(.round)
    cg.setLineWidth(max(2.0, s * 0.056))
    cg.replacePathWithStrokedPath()
    cg.clip()
    let uColors = [
        CGColor(red: 0.05, green: 0.24, blue: 0.62, alpha: 1.0),
        CGColor(red: 0.04, green: 0.62, blue: 0.80, alpha: 1.0)
    ] as CFArray
    let uGrad = CGGradient(colorsSpace: colorSpace, colors: uColors, locations: [0.0, 1.0])!
    cg.drawLinearGradient(
        uGrad,
        start: CGPoint(x: s * 0.5, y: s * 0.34),
        end: CGPoint(x: s * 0.5, y: s * 0.64),
        options: []
    )
    cg.restoreGState()

    // Luminous endpoint nodes on top of the "U" representing dual-endpoint VPN tunnel
    let dotR = s * 0.024
    for dx in [-uWidth * 0.5, uWidth * 0.5] {
        let dotRect = CGRect(x: s * 0.5 + dx - dotR, y: uTopY - dotR, width: dotR * 2, height: dotR * 2)
        cg.setFillColor(CGColor(red: 0.96, green: 1.0, blue: 1.0, alpha: 1.0))
        cg.fillEllipse(in: dotRect)
    }

    cg.restoreGState() // end squircle clip
    NSGraphicsContext.restoreGraphicsState()
    return rep
}

let specs: [(name: String, size: Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024)
]

for spec in specs {
    let rep = renderIconImage(pixelSize: spec.size)
    let data = rep.representation(using: .png, properties: [:])!
    let path = (outDir as NSString).appendingPathComponent(spec.name)
    try data.write(to: URL(fileURLWithPath: path))
}

print("Generated iconset at \(outDir) (\(specs.count) PNGs)")
