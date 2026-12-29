package com.airplaymirror.tv.ui

import android.content.Context
import android.util.AttributeSet
import android.view.SurfaceView
import kotlin.math.roundToInt

/**
 * SurfaceView that scales video to fit inside the TV display while preserving
 * exact portrait or landscape aspect ratio (letterboxing / pillarboxing).
 */
class AspectRatioSurfaceView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : SurfaceView(context, attrs, defStyleAttr) {

    private var videoWidth = 1920
    private var videoHeight = 1080

    fun setVideoSize(width: Int, height: Int) {
        if (width <= 0 || height <= 0) return
        if (videoWidth == width && videoHeight == height) return
        videoWidth = width
        videoHeight = height
        requestLayout()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val availWidth = MeasureSpec.getSize(widthMeasureSpec)
        val availHeight = MeasureSpec.getSize(heightMeasureSpec)

        if (availWidth <= 0 || availHeight <= 0 || videoWidth <= 0 || videoHeight <= 0) {
            super.onMeasure(widthMeasureSpec, heightMeasureSpec)
            return
        }

        val videoAspect = videoWidth.toFloat() / videoHeight.toFloat()
        val viewAspect = availWidth.toFloat() / availHeight.toFloat()

        val measuredWidth: Int
        val measuredHeight: Int
        if (videoAspect > viewAspect) {
            measuredWidth = availWidth
            measuredHeight = (availWidth / videoAspect).roundToInt().coerceAtLeast(1)
        } else {
            measuredHeight = availHeight
            measuredWidth = (availHeight * videoAspect).roundToInt().coerceAtLeast(1)
        }

        setMeasuredDimension(measuredWidth, measuredHeight)
    }
}
