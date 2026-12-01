// Build the original geometric vault mark using macOS drawing primitives.
import AppKit
import CoreGraphics
let side = 1024
let space = CGColorSpaceCreateDeviceRGB()
guard let c = CGContext(data:nil, width:side, height:side, bitsPerComponent:8, bytesPerRow:0, space:space, bitmapInfo:CGImageAlphaInfo.premultipliedLast.rawValue) else { exit(1) }
func color(_ hex: Int) -> CGColor {
    CGColor(red:CGFloat((hex >> 16) & 255)/255, green:CGFloat((hex >> 8) & 255)/255, blue:CGFloat(hex & 255)/255, alpha:1)
}
func polygon(_ points: [(Int,Int)], _ hex:Int) {
    c.beginPath()
    for (i,p) in points.enumerated() {
        let v = CGPoint(x:p.0, y:p.1)
        if i == 0 { c.move(to:v) } else { c.addLine(to:v) }
    }
    c.closePath(); c.setFillColor(color(hex)); c.fillPath()
}
let shell = CGPath(roundedRect:CGRect(x:64,y:64,width:896,height:896),cornerWidth:198,cornerHeight:198,transform:nil)
c.setFillColor(color(0x222723)); c.addPath(shell); c.fillPath()
c.saveGState(); c.addPath(shell); c.clip()
c.setStrokeColor(color(0x343b34)); c.setLineWidth(2)
for i in stride(from:80,through:950,by:72) {
    c.move(to:CGPoint(x:i,y:64)); c.addLine(to:CGPoint(x:i,y:960))
    c.move(to:CGPoint(x:64,y:i)); c.addLine(to:CGPoint(x:960,y:i))
}
c.strokePath(); c.restoreGState()
polygon([(280,401),(469,737),(707,796),(538,491)],0xE5F546)
polygon([(280,401),(538,491),(707,796),(674,492),(495,223)],0xB4C527)
polygon([(280,401),(538,491),(495,223)],0x89991C)
polygon([(357,417),(487,639),(595,668),(468,450)],0x242A23)
polygon([(545,297),(711,557),(742,517),(603,291)],0xE5F546)
guard let img = c.makeImage(), let data = NSBitmapImageRep(cgImage:img).representation(using:.png,properties:[:]) else {exit(1)}
try data.write(to:URL(fileURLWithPath:CommandLine.arguments[1]))
