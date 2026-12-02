// macOS 工具栏和资料类型使用同一套离线图标。导出的透明蒙版由当前主题着色。
import AppKit
import Foundation

let source = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let frontend = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
// 只覆盖 Cargo 输出目录里的图标，共享前端可直接预览 Windows 版。
try FileManager.default.copyItem(at: source, to: frontend)
let directory = frontend.appendingPathComponent("icons", isDirectory: true)
let symbols = [
    "all":"square.3.layers.3d", "uncategorized":"tray", "trash":"trash",
    "folder":"folder", "plus":"plus", "sync":"laptopcomputer", "mcp":"point.3.connected.trianglepath.dotted",
    "backup":"arrow.counterclockwise", "settings":"gearshape", "about":"info.circle", "lock":"lock",
    "search":"magnifyingglass", "right":"chevron.right", "down":"chevron.down",
    "eye":"eye", "eye-off":"eye.slash", "copy":"doc.on.doc", "edit":"pencil",
    "login":"person", "totp":"checkmark.shield", "recovery":"ellipsis.rectangle",
    "token":"chevron.left.forwardslash.chevron.right", "app":"square.3.layers.3d",
    "rsa":"key", "database":"cylinder", "server":"server.rack", "wifi":"wifi",
    "certificate":"checkmark.seal", "identity":"person.text.rectangle", "card":"creditcard",
    "bank":"building.columns", "license":"ticket", "note":"note.text", "custom":"slider.horizontal.3",
    "safe":"lock.square"
]
func canvas(_ draw: (NSRect)->Void) -> NSBitmapImageRep {
    let side=72
    let bitmap=NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:side,pixelsHigh:side,bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current=NSGraphicsContext(bitmapImageRep:bitmap)
    draw(NSRect(x:0,y:0,width:side,height:side))
    NSGraphicsContext.restoreGraphicsState()
    return bitmap
}
for (name,symbol) in symbols {
    guard let image=NSImage(systemSymbolName:symbol,accessibilityDescription:nil)?.withSymbolConfiguration(.init(pointSize:48,weight:.regular)) else {
        fatalError("Missing symbol: "+symbol)
    }
    let bitmap=canvas { rect in
        let size=image.size, scale=64 / max(size.width,size.height)
        let width=size.width*scale, height=size.height*scale
        image.draw(in:NSRect(x:(rect.width-width)/2,y:(rect.height-height)/2,width:width,height:height))
    }
    try bitmap.representation(using:.png,properties:[:])!.write(to:directory.appendingPathComponent(name+".png"))
}
// 品牌晶体是单独绘制的轮廓，构成标志的各条棱在小尺寸仍可辨认。
let brand=canvas { _ in
    let p=NSBezierPath();p.lineWidth=3.5;p.lineJoinStyle = .round;p.lineCapStyle = .round
    let top=NSPoint(x:38,y:68),leftTop=NSPoint(x:16,y:46),left=NSPoint(x:12,y:21),bottom=NSPoint(x:33,y:4),right=NSPoint(x:56,y:24),rightTop=NSPoint(x:49,y:49)
    p.move(to:top);for v in [leftTop,left,bottom,right,rightTop,top]{p.line(to:v)}
    p.move(to:top);p.line(to:NSPoint(x:29,y:32));p.line(to:bottom)
    p.move(to:left);p.line(to:NSPoint(x:29,y:32));p.move(to:rightTop);p.line(to:bottom)
    NSColor.white.setStroke();p.stroke()
}
try brand.representation(using:.png,properties:[:])!.write(to:directory.appendingPathComponent("crystal.png"))
