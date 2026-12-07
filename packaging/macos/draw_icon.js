// Draws the app icon, in the app's black-and-green look: a chat bubble holding a terminal prompt.
// macOS only (it uses AppKit through JavaScript for Automation, which comes with macOS). Run:
//     osascript -l JavaScript packaging/macos/draw_icon.js packaging/icon.png
// It draws a 1024 x 1024 PNG, the size macOS wants its largest icon. The shape sits inside Apple's
// icon grid (an 824-point rounded square with a margin round it), so it lines up with other apps.
ObjC.import('AppKit');

function run(argv) {
    const size = 1024;
    const rgb = (hex, alpha = 1) => $.NSColor.colorWithSRGBRedGreenBlueAlpha(
        parseInt(hex.slice(0, 2), 16) / 255, parseInt(hex.slice(2, 4), 16) / 255,
        parseInt(hex.slice(4, 6), 16) / 255, alpha);
    const GREEN = rgb('33ff66'), BRIGHT_GREEN = rgb('8cffa8'), DIM_GREEN = rgb('1d8a3a');

    const bitmap = $.NSBitmapImageRep.alloc.initWithBitmapDataPlanesPixelsWidePixelsHighBitsPerSampleSamplesPerPixelHasAlphaIsPlanarColorSpaceNameBytesPerRowBitsPerPixel(
        null, size, size, 8, 4, true, false, $.NSDeviceRGBColorSpace, 0, 0);
    $.NSGraphicsContext.saveGraphicsState;
    $.NSGraphicsContext.setCurrentContext($.NSGraphicsContext.graphicsContextWithBitmapImageRep(bitmap));

    // The tile: near-black, with a thin dim green edge
    const tile = $.NSBezierPath.bezierPathWithRoundedRectXRadiusYRadius($.NSMakeRect(100, 100, 824, 824), 185, 185);
    rgb('070b08').setFill;
    tile.fill;
    DIM_GREEN.setStroke;
    tile.setLineWidth(6);
    tile.stroke;

    // The chat bubble: a rounded rectangle with its tail at the bottom left, drawn as one outline
    // (clockwise from the top left), so the tail joins the bubble instead of crossing its edge
    const [left, bottom, right, top, radius] = [232, 360, 792, 760, 90];
    const point = (x, y) => $.NSMakePoint(x, y);
    const bubble = $.NSBezierPath.bezierPath;
    bubble.moveToPoint(point(left + radius, top));
    bubble.appendBezierPathWithArcFromPointToPointRadius(point(right, top), point(right, bottom), radius);
    bubble.appendBezierPathWithArcFromPointToPointRadius(point(right, bottom), point(left, bottom), radius);
    bubble.lineToPoint(point(450, bottom));
    bubble.lineToPoint(point(300, 250));  // the tip of the tail
    bubble.lineToPoint(point(350, bottom));
    bubble.appendBezierPathWithArcFromPointToPointRadius(point(left, bottom), point(left, top), radius);
    bubble.appendBezierPathWithArcFromPointToPointRadius(point(left, top), point(right, top), radius);
    bubble.closePath;
    rgb('33ff66', 0.08).setFill;  // a faint glow inside
    bubble.fill;
    GREEN.setStroke;
    bubble.setLineWidth(34);
    bubble.setLineJoinStyle($.NSLineJoinStyleRound);
    bubble.stroke;

    // The prompt inside it: >_
    const font = $.NSFont.fontWithNameSize('Menlo-Bold', 250) || $.NSFont.boldSystemFontOfSize(250);
    const attributes = $.NSDictionary.dictionaryWithObjectsForKeys(
        $([font, BRIGHT_GREEN]), $([$.NSFontAttributeName, $.NSForegroundColorAttributeName]));
    const prompt = $.NSString.alloc.initWithString('>_');
    const textSize = prompt.sizeWithAttributes(attributes);
    prompt.drawAtPointWithAttributes($.NSMakePoint(512 - textSize.width / 2, 560 - textSize.height / 2), attributes);

    $.NSGraphicsContext.restoreGraphicsState;
    const png = bitmap.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $({}));
    if (!png.writeToFileAtomically(argv[0], true)) throw new Error(`Couldn't write ${argv[0]}`);
}
