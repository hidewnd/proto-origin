import SwiftUI

enum EndfieldIconName: String, CaseIterable {
    case all, uncategorized, trash, folder, sync, mcp, backup, settings, about
    case plus, lock, search, right, down, eye, eyeOff = "eye-off", copy, edit, safe
    case crystal, faceid
    case login, totp, recovery, token, app, rsa, database, server, wifi, certificate
    case identity, card, bank, license, note, custom
}

/// 工业几何矢量图标（1:1 复刻自 scripts/generate-ui-icons.mjs）
struct EndfieldIcon: View {
    let name: EndfieldIconName
    var size: CGFloat = 18
    var color: Color = .primary
    var lineWidth: CGFloat = 1.85

    init(_ name: EndfieldIconName, size: CGFloat = 18, color: Color = .primary, lineWidth: CGFloat = 1.85) {
        self.name = name
        self.size = size
        self.color = color
        self.lineWidth = lineWidth
    }

    init(templateIcon: String, size: CGFloat = 18, color: Color = .primary) {
        self.name = EndfieldIconName(rawValue: templateIcon) ?? .custom
        self.size = size
        self.color = color
    }

    var body: some View {
        Canvas { ctx, canvasSize in
            let s = min(canvasSize.width, canvasSize.height) / 24.0
            let stroke = StrokeStyle(lineWidth: lineWidth * s, lineCap: .butt, lineJoin: .miter)

            func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: x * s, y: y * s) }
            func poly(_ pts: [(CGFloat, CGFloat)], closed: Bool = false) -> Path {
                var path = Path()
                guard let first = pts.first else { return path }
                path.move(to: p(first.0, first.1))
                for pt in pts.dropFirst() { path.addLine(to: p(pt.0, pt.1)) }
                if closed { path.closeSubpath() }
                return path
            }
            func line(_ x1: CGFloat, _ y1: CGFloat, _ x2: CGFloat, _ y2: CGFloat) -> Path {
                poly([(x1, y1), (x2, y2)])
            }
            func diamond(_ cx: CGFloat, _ cy: CGFloat, _ r: CGFloat) -> Path {
                poly([(cx, cy - r), (cx + r, cy), (cx, cy + r), (cx - r, cy)], closed: true)
            }

            switch name {
            case .crystal:
                ctx.stroke(poly([(12, 2.2), (18.5, 8.2), (16.6, 17.2), (12, 21.8), (7.4, 17.2), (5.5, 8.2)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(12, 2.2), (12, 11.8), (8.8, 16.2)]), with: .color(color), style: stroke)
                ctx.stroke(line(12, 11.8, 15.2, 16.2), with: .color(color), style: stroke)
                ctx.stroke(line(5.5, 8.2, 12, 11.8), with: .color(color), style: stroke)
                ctx.stroke(line(18.5, 8.2, 12, 11.8), with: .color(color), style: stroke)

            case .all:
                ctx.stroke(poly([(12, 3), (20.5, 7.5), (12, 12), (3.5, 7.5)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(3.5, 12), (12, 16.5), (20.5, 12)]), with: .color(color), style: stroke)
                ctx.stroke(poly([(3.5, 16.5), (12, 21), (20.5, 16.5)]), with: .color(color), style: stroke)

            case .uncategorized:
                ctx.stroke(poly([(3.5, 13), (8.2, 13), (9.8, 15.2), (14.2, 15.2), (15.8, 13), (20.5, 13), (20.5, 19.5), (3.5, 19.5)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(4.5, 13), (6.2, 5.5), (17.8, 5.5), (19.5, 13)]), with: .color(color), style: stroke)
                ctx.stroke(line(9, 9, 15, 9), with: .color(color), style: stroke)

            case .trash:
                ctx.stroke(line(4.5, 6.5, 19.5, 6.5), with: .color(color), style: stroke)
                ctx.stroke(poly([(9.5, 6.5), (9.5, 4.2), (14.5, 4.2), (14.5, 6.5)]), with: .color(color), style: stroke)
                ctx.stroke(poly([(6.2, 6.5), (7.4, 19.8), (16.6, 19.8), (17.8, 6.5)]), with: .color(color), style: stroke)
                ctx.stroke(line(10, 10.2, 10, 16.2), with: .color(color), style: stroke)
                ctx.stroke(line(14, 10.2, 14, 16.2), with: .color(color), style: stroke)

            case .folder:
                ctx.stroke(poly([(3, 5.5), (9.6, 5.5), (11.6, 8), (21, 8), (21, 18.8), (3, 18.8)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(line(6.5, 12, 11, 12), with: .color(color), style: stroke)

            case .sync:
                ctx.stroke(poly([(3.25, 4.75), (17.25, 4.75), (20.75, 8.25), (20.75, 15.5), (3.25, 15.5)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(line(12, 15.5, 12, 19.25), with: .color(color), style: stroke)
                ctx.stroke(line(8, 19.25, 16, 19.25), with: .color(color), style: stroke)
                ctx.stroke(line(6.25, 7.75, 9.5, 7.75), with: .color(color), style: stroke)

            case .mcp:
                ctx.stroke(diamond(12, 5.7, 2.3), with: .color(color), style: stroke)
                ctx.stroke(diamond(5.5, 17.3, 2.3), with: .color(color), style: stroke)
                ctx.stroke(diamond(18.5, 17.3, 2.3), with: .color(color), style: stroke)
                ctx.stroke(line(10.6, 7.2, 6.6, 15.3), with: .color(color), style: stroke)
                ctx.stroke(line(13.4, 7.2, 17.4, 15.3), with: .color(color), style: stroke)
                ctx.stroke(line(7.8, 17.3, 16.2, 17.3), with: .color(color), style: stroke)

            case .backup:
                var arc = Path()
                arc.addArc(center: p(12, 12), radius: 7.5 * s, startAngle: .degrees(180), endAngle: .degrees(230), clockwise: true)
                ctx.stroke(arc, with: .color(color), style: stroke)
                ctx.stroke(poly([(4.2, 3.8), (4.2, 8.2), (8.6, 8.2)]), with: .color(color), style: stroke)
                ctx.fill(diamond(12, 12, 1.8), with: .color(color))

            case .settings:
                ctx.stroke(poly([(10.2, 3.4), (13.8, 3.4), (14.8, 6.2), (17.5, 7.3), (20.1, 6.1), (21.6, 8.7), (19.6, 10.8), (19.6, 13.2), (21.6, 15.3), (20.1, 17.9), (17.5, 16.7), (14.8, 17.8), (13.8, 20.6), (10.2, 20.6), (9.2, 17.8), (6.5, 16.7), (3.9, 17.9), (2.4, 15.3), (4.4, 13.2), (4.4, 10.8), (2.4, 8.7), (3.9, 6.1), (6.5, 7.3), (9.2, 6.2)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(12, 9.2), (14.5, 10.6), (14.5, 13.4), (12, 14.8), (9.5, 13.4), (9.5, 10.6)], closed: true), with: .color(color), style: stroke)

            case .about:
                ctx.stroke(poly([(7.5, 3.5), (16.5, 3.5), (20.5, 7.5), (20.5, 16.5), (16.5, 20.5), (7.5, 20.5), (3.5, 16.5), (3.5, 7.5)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(line(12, 10.8, 12, 16.8), with: .color(color), style: stroke)
                ctx.fill(diamond(12, 7.9, 1.3), with: .color(color))

            case .plus:
                ctx.stroke(line(12, 4.5, 12, 19.5), with: .color(color), style: stroke)
                ctx.stroke(line(4.5, 12, 19.5, 12), with: .color(color), style: stroke)

            case .lock:
                ctx.stroke(poly([(5.2, 10.5), (16.3, 10.5), (18.8, 13), (18.8, 20.2), (5.2, 20.2)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(8.2, 10.5), (8.2, 7.5), (10.2, 4.5), (13.8, 4.5), (15.8, 7.5), (15.8, 10.5)]), with: .color(color), style: stroke)
                ctx.stroke(line(12, 14, 12, 17), with: .color(color), style: stroke)

            case .search:
                ctx.stroke(poly([(8.2, 4), (13.2, 4), (16.5, 7.3), (16.5, 12.3), (13.2, 15.6), (8.2, 15.6), (4.9, 12.3), (4.9, 7.3)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(line(15.1, 14.2, 20, 19.1), with: .color(color), style: StrokeStyle(lineWidth: 2.2 * s, lineCap: .butt, lineJoin: .miter))
                ctx.stroke(line(9.2, 9.8, 12.2, 9.8), with: .color(color), style: StrokeStyle(lineWidth: 1.4 * s, lineCap: .butt, lineJoin: .miter))

            case .right:
                ctx.stroke(poly([(9, 5.5), (15.5, 12), (9, 18.5)]), with: .color(color), style: stroke)

            case .down:
                ctx.stroke(poly([(5.5, 9), (12, 15.5), (18.5, 9)]), with: .color(color), style: stroke)

            case .eye:
                ctx.stroke(poly([(2.5, 12), (7.2, 6.2), (16.8, 6.2), (21.5, 12), (16.8, 17.8), (7.2, 17.8)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(diamond(12, 12, 3), with: .color(color), style: stroke)

            case .eyeOff:
                ctx.stroke(poly([(4.5, 8.2), (7.2, 6.2), (16.8, 6.2), (21.5, 12), (19, 15.1)]), with: .color(color), style: stroke)
                ctx.stroke(poly([(15.8, 17.8), (7.2, 17.8), (2.5, 12), (4.8, 9.2)]), with: .color(color), style: stroke)
                ctx.stroke(line(3.8, 4.2, 20.2, 20.2), with: .color(color), style: stroke)

            case .copy:
                ctx.stroke(poly([(8.5, 4), (17, 4), (19.8, 6.8), (19.8, 16.2), (8.5, 16.2)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(5.2, 8.2), (5.2, 20), (15.2, 20)]), with: .color(color), style: stroke)

            case .edit:
                ctx.stroke(poly([(4.5, 16.2), (15.2, 5.5), (18.5, 8.8), (7.8, 19.5), (4.2, 19.8)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(line(13, 7.7, 16.3, 11), with: .color(color), style: stroke)
                ctx.stroke(line(12, 19.8, 20, 19.8), with: .color(color), style: stroke)

            case .safe:
                ctx.stroke(poly([(4, 4.2), (17.2, 4.2), (20, 7), (20, 19.8), (4, 19.8)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(diamond(12, 11.7, 2.5), with: .color(color), style: stroke)
                ctx.stroke(line(12, 14.2, 12, 16.5), with: .color(color), style: stroke)

            case .faceid:
                ctx.stroke(poly([(4, 8), (4, 4), (8, 4)]), with: .color(color), style: stroke)
                ctx.stroke(poly([(16, 4), (20, 4), (20, 8)]), with: .color(color), style: stroke)
                ctx.stroke(poly([(20, 16), (20, 20), (16, 20)]), with: .color(color), style: stroke)
                ctx.stroke(poly([(8, 20), (4, 20), (4, 16)]), with: .color(color), style: stroke)
                ctx.stroke(line(9, 9, 9, 11), with: .color(color), style: stroke)
                ctx.stroke(line(15, 9, 15, 11), with: .color(color), style: stroke)
                ctx.stroke(poly([(12, 9), (12, 13.5), (11, 13.5)]), with: .color(color), style: stroke)
                ctx.stroke(poly([(9.5, 15.6), (12, 16.7), (14.5, 15.6)]), with: .color(color), style: stroke)

            case .login:
                ctx.stroke(diamond(12, 7.7, 3.5), with: .color(color), style: stroke)
                ctx.stroke(poly([(4.8, 19.8), (7.4, 14.5), (16.6, 14.5), (19.2, 19.8)], closed: true), with: .color(color), style: stroke)

            case .totp:
                ctx.stroke(poly([(12, 3.2), (19.2, 6), (19.2, 12.5), (16.1, 17.6), (12, 21), (7.9, 17.6), (4.8, 12.5), (4.8, 6)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(8.6, 12), (11.1, 14.5), (15.6, 9.5)]), with: .color(color), style: stroke)

            case .recovery:
                ctx.stroke(poly([(3.2, 7.5), (18.4, 7.5), (20.8, 9.9), (20.8, 16.5), (3.2, 16.5)], closed: true), with: .color(color), style: stroke)
                ctx.fill(diamond(7.5, 12, 1.2), with: .color(color))
                ctx.fill(diamond(12, 12, 1.2), with: .color(color))
                ctx.fill(diamond(16.5, 12, 1.2), with: .color(color))

            case .token:
                ctx.stroke(poly([(8, 7.2), (3.5, 12), (8, 16.8)]), with: .color(color), style: stroke)
                ctx.stroke(poly([(16, 7.2), (20.5, 12), (16, 16.8)]), with: .color(color), style: stroke)
                ctx.stroke(line(13.8, 5.5, 10.2, 18.5), with: .color(color), style: stroke)

            case .app:
                ctx.stroke(Path(CGRect(x: 4 * s, y: 4 * s, width: 6.5 * s, height: 6.5 * s)), with: .color(color), style: stroke)
                ctx.stroke(poly([(13.5, 4), (18, 4), (20, 6), (20, 10.5), (13.5, 10.5)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(Path(CGRect(x: 4 * s, y: 13.5 * s, width: 6.5 * s, height: 6.5 * s)), with: .color(color), style: stroke)
                ctx.stroke(Path(CGRect(x: 13.5 * s, y: 13.5 * s, width: 6.5 * s, height: 6.5 * s)), with: .color(color), style: stroke)

            case .rsa:
                ctx.stroke(diamond(7.2, 10.9, 3.4), with: .color(color), style: stroke)
                ctx.stroke(line(10.6, 10.9, 20.5, 10.9), with: .color(color), style: stroke)
                ctx.stroke(line(16.5, 10.9, 16.5, 14.8), with: .color(color), style: stroke)
                ctx.stroke(line(19.6, 10.9, 19.6, 13.8), with: .color(color), style: stroke)

            case .database:
                ctx.stroke(poly([(4.5, 6.2), (7.2, 4.2), (16.8, 4.2), (19.5, 6.2), (19.5, 17.8), (16.8, 19.8), (7.2, 19.8), (4.5, 17.8)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(line(4.5, 9.5, 19.5, 9.5), with: .color(color), style: stroke)
                ctx.stroke(line(4.5, 14.5, 19.5, 14.5), with: .color(color), style: stroke)
                ctx.stroke(line(8, 6.8, 10.5, 6.8), with: .color(color), style: stroke)

            case .server:
                ctx.stroke(poly([(3.8, 4.5), (18, 4.5), (20.2, 6.7), (20.2, 10.8), (3.8, 10.8)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(3.8, 13.5), (18, 13.5), (20.2, 15.7), (20.2, 19.5), (3.8, 19.5)], closed: true), with: .color(color), style: stroke)
                ctx.fill(diamond(7.5, 7.7, 1.1), with: .color(color))
                ctx.fill(diamond(7.5, 16.5, 1.1), with: .color(color))
                ctx.stroke(line(11.5, 7.7, 16.5, 7.7), with: .color(color), style: stroke)
                ctx.stroke(line(11.5, 16.5, 16.5, 16.5), with: .color(color), style: stroke)

            case .wifi:
                ctx.stroke(poly([(3.5, 9.5), (12, 4.8), (20.5, 9.5)]), with: .color(color), style: stroke)
                ctx.stroke(poly([(6.5, 13.2), (12, 9.8), (17.5, 13.2)]), with: .color(color), style: stroke)
                ctx.fill(diamond(12, 18, 2.2), with: .color(color))

            case .certificate:
                ctx.stroke(poly([(8.2, 3.6), (15.8, 3.6), (20.4, 8.2), (20.4, 15.8), (15.8, 20.4), (8.2, 20.4), (3.6, 15.8), (3.6, 8.2)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(8.6, 12.2), (11.1, 14.7), (15.6, 9.6)]), with: .color(color), style: stroke)

            case .identity:
                ctx.stroke(poly([(3, 5.2), (18.2, 5.2), (21, 8), (21, 18.8), (3, 18.8)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(diamond(8.2, 11.5, 2.0), with: .color(color), style: stroke)
                ctx.stroke(line(5.8, 15.8, 10.6, 15.8), with: .color(color), style: stroke)
                ctx.stroke(line(13, 10.2, 18, 10.2), with: .color(color), style: stroke)
                ctx.stroke(line(13, 14.2, 16.8, 14.2), with: .color(color), style: stroke)

            case .card:
                ctx.stroke(poly([(3, 5.5), (18.4, 5.5), (21, 8.1), (21, 18.5), (3, 18.5)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(line(3, 10.2, 21, 10.2), with: .color(color), style: stroke)
                ctx.stroke(line(6.2, 14.5, 10.2, 14.5), with: .color(color), style: stroke)

            case .bank:
                ctx.stroke(poly([(12, 3.5), (20.5, 8.2), (3.5, 8.2)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(line(6.2, 8.2, 6.2, 17), with: .color(color), style: stroke)
                ctx.stroke(line(12, 8.2, 12, 17), with: .color(color), style: stroke)
                ctx.stroke(line(17.8, 8.2, 17.8, 17), with: .color(color), style: stroke)
                ctx.stroke(line(3.5, 19.5, 20.5, 19.5), with: .color(color), style: stroke)

            case .license:
                ctx.stroke(poly([(3.2, 6.2), (18.5, 6.2), (20.8, 8.5), (20.8, 10.5), (19.2, 12), (20.8, 13.5), (20.8, 17.8), (3.2, 17.8), (3.2, 13.5), (4.8, 12), (3.2, 10.5)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(diamond(12, 12, 2.5), with: .color(color), style: stroke)

            case .note:
                ctx.stroke(poly([(5, 3.5), (15.2, 3.5), (19, 7.3), (19, 20.5), (5, 20.5)], closed: true), with: .color(color), style: stroke)
                ctx.stroke(poly([(14.8, 3.5), (14.8, 7.7), (19, 7.7)]), with: .color(color), style: stroke)
                ctx.stroke(line(8.2, 11.5, 15.8, 11.5), with: .color(color), style: stroke)
                ctx.stroke(line(8.2, 15.5, 13.5, 15.5), with: .color(color), style: stroke)

            case .custom:
                ctx.stroke(line(4, 6.5, 20, 6.5), with: .color(color), style: stroke)
                ctx.fill(Path(CGRect(x: 8.2 * s, y: 4.5 * s, width: 3.6 * s, height: 4 * s)), with: .color(color))
                ctx.stroke(line(4, 12, 20, 12), with: .color(color), style: stroke)
                ctx.fill(Path(CGRect(x: 13.2 * s, y: 10 * s, width: 3.6 * s, height: 4 * s)), with: .color(color))
                ctx.stroke(line(4, 17.5, 20, 17.5), with: .color(color), style: stroke)
                ctx.fill(Path(CGRect(x: 6.5 * s, y: 15.5 * s, width: 3.6 * s, height: 4 * s)), with: .color(color))
            }
        }
        .frame(width: size, height: size)
    }
}
