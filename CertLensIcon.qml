import QtQuick

// Crisp monochrome/status-tinted TLS certificate shield icon rendered via Canvas.
Item {
  id: root
  property color iconColor: "#e8edf6"
  property real strokeRatio: 0.095

  implicitWidth: 16
  implicitHeight: 16

  onIconColorChanged: canvas.requestPaint()
  onWidthChanged: canvas.requestPaint()
  onHeightChanged: canvas.requestPaint()

  Canvas {
    id: canvas
    anchors.fill: parent
    antialiasing: true
    renderTarget: Canvas.FramebufferObject

    onPaint: {
      var ctx = getContext("2d")
      ctx.reset()
      var w = width
      var h = height
      if (w <= 0 || h <= 0) return

      var s = Math.min(w, h)
      var ox = (w - s) * 0.5
      var oy = (h - s) * 0.5
      var lw = Math.max(1.25, s * root.strokeRatio)

      ctx.strokeStyle = root.iconColor
      ctx.fillStyle = root.iconColor
      ctx.lineWidth = lw
      ctx.lineCap = "round"
      ctx.lineJoin = "round"

      // Shield outline
      ctx.beginPath()
      ctx.moveTo(ox + s * 0.50, oy + s * 0.10)
      ctx.lineTo(ox + s * 0.84, oy + s * 0.24)
      ctx.lineTo(ox + s * 0.84, oy + s * 0.50)
      ctx.quadraticCurveTo(ox + s * 0.84, oy + s * 0.77, ox + s * 0.50, oy + s * 0.90)
      ctx.quadraticCurveTo(ox + s * 0.16, oy + s * 0.77, ox + s * 0.16, oy + s * 0.50)
      ctx.lineTo(ox + s * 0.16, oy + s * 0.24)
      ctx.closePath()
      ctx.stroke()

      // Checkmark inside shield
      ctx.beginPath()
      ctx.moveTo(ox + s * 0.34, oy + s * 0.51)
      ctx.lineTo(ox + s * 0.46, oy + s * 0.63)
      ctx.lineTo(ox + s * 0.68, oy + s * 0.39)
      ctx.stroke()
    }
  }
}
