"""Test frames and the preprocessing that a vision model needs before it can use them.

A camera frame here is 320 x 240 pixels, each pixel 3 bytes (red, green, blue), stored row by row,
so a frame is 230,400 bytes. The model wants 224 x 224 pixels, as 3 planes of float32 numbers (all
red values, then all green, then all blue), each value normalised as (v / 255 - mean) / std with
the per-colour means and standard deviations used for ImageNet models.

frame(stream, index) draws the same picture every time it is called with the same numbers, so
the receiver can redraw the frame the camera sent and check its own output against it.
"""
import numpy as np

W, H = 320, 240          # camera frame
OW, OH = 224, 224        # model input
MEAN = np.array([0.485, 0.456, 0.406], dtype=np.float32)
STD = np.array([0.229, 0.224, 0.225], dtype=np.float32)
FRAC_BITS = 8            # interpolation weights are whole numbers from 0 to 256


def frame(stream, index):
    y, x = np.mgrid[0:H, 0:W]
    img = np.empty((H, W, 3), dtype=np.uint8)
    img[..., 0] = (x + 3 * index) % 256
    img[..., 1] = (y * 2 + stream * 40) % 256
    img[..., 2] = ((x // 16 + y // 16 + index) % 2) * 200
    cx = (index * 4) % (W - 40)
    img[100:140, cx:cx + 40] = (255, 255, 0)
    return img


def axis_table(n_in, n_out):
    """For each output position, the two input positions to mix and the weight of the second one.

    The output pixel's centre o + 0.5 maps to (o + 0.5) * n_in / n_out in input coordinates, and
    the input pixel whose centre is there is at s = that - 0.5. Its two neighbours are floor(s)
    and floor(s) + 1, and the weight of the second is s - floor(s), rounded to 1/256.
    These numbers depend only on the sizes, so they are computed once and reused for every frame.
    This is the memoised arithmetic: a table look-up in place of a division per pixel.
    """
    s = np.clip((np.arange(n_out) + 0.5) * n_in / n_out - 0.5, 0, n_in - 1)
    i0 = np.floor(s).astype(np.int64)
    i1 = np.minimum(i0 + 1, n_in - 1)
    w1 = np.round((s - i0) * (1 << FRAC_BITS)).astype(np.int64)
    return i0, i1, w1


X0, X1, WX = axis_table(W, OW)
Y0, Y1, WY = axis_table(H, OH)
ONE = 1 << FRAC_BITS
# NORM_LUT[c, v] is the normalised float for colour c and byte value v, so normalising a pixel is
# one look-up instead of a division, a subtraction and another division.
NORM_LUT = ((np.arange(256, dtype=np.float32)[None, :] / 255 - MEAN[:, None]) / STD[:, None]).astype(np.float32)


def resize_rows(top, bottom, wy):
    """Mixes two input rows (each W x 3, uint8) into one output row (OW x 3, uint8) with whole-number
    arithmetic only. The result is rounded to the nearest byte value."""
    t = top.astype(np.int64)
    b = bottom.astype(np.int64)
    wx = WX[:, None]
    row_t = (ONE - wx) * t[X0] + wx * t[X1]
    row_b = (ONE - wx) * b[X0] + wx * b[X1]
    v = (ONE - wy) * row_t + wy * row_b
    return ((v + (1 << (2 * FRAC_BITS - 1))) >> (2 * FRAC_BITS)).astype(np.uint8)


def normalise(rows_u8):
    """rows_u8 has shape (..., 3). Returns float32 planes of shape (3, ...)."""
    return np.stack([NORM_LUT[c][rows_u8[..., c]] for c in range(3)])


def reference(img):
    """The whole-frame version: resize every output row, then normalise. Same arithmetic."""
    out = np.stack([resize_rows(img[Y0[o]], img[Y1[o]], WY[o]) for o in range(OH)])
    return normalise(out)


def float_reference(img):
    """Bilinear resize in floating point with no rounding, to measure what the whole numbers cost."""
    f = img.astype(np.float64)
    s = np.clip((np.arange(OW) + 0.5) * W / OW - 0.5, 0, W - 1)
    x0 = np.floor(s).astype(int); x1 = np.minimum(x0 + 1, W - 1); fx = (s - x0)[None, :, None]
    s = np.clip((np.arange(OH) + 0.5) * H / OH - 0.5, 0, H - 1)
    y0 = np.floor(s).astype(int); y1 = np.minimum(y0 + 1, H - 1); fy = (s - y0)[:, None, None]
    top = (1 - fx) * f[y0][:, x0] + fx * f[y0][:, x1]
    bot = (1 - fx) * f[y1][:, x0] + fx * f[y1][:, x1]
    return (1 - fy) * top + fy * bot
