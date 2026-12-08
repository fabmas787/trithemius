/*
 * Optional C99 libjpeg bridge for ciphers/stego_dct.py.
 * Handles baseline (SOF0) and progressive (SOF2) luminance quantized DCT extraction
 * from in-memory JPEG buffers without temporary files or process crashes on bad input.
 */

#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <jpeglib.h>
#include <jerror.h>

struct stego_err_mgr {
    struct jpeg_error_mgr pub;
    jmp_buf setjmp_buf;
};

static void stego_error_exit(j_common_ptr cinfo) {
    struct stego_err_mgr *err = (struct stego_err_mgr *)cinfo->err;
    longjmp(err->setjmp_buf, 1);
}

int stego_read_jpeg_luma(
    const unsigned char *buf,
    size_t len,
    int *out_width,
    int *out_height,
    int *out_blocks_h,
    int *out_blocks_w,
    int *out_progressive,
    short **out_blocks,
    unsigned short *out_qtable_64
) {
    if (!buf || len == 0 || !out_width || !out_height || !out_blocks_h || !out_blocks_w || !out_progressive || !out_blocks || !out_qtable_64) {
        return -1;
    }

    struct jpeg_decompress_struct cinfo;
    struct stego_err_mgr jerr;
    jvirt_barray_ptr *coef_arrays = NULL;
    short *volatile blocks_buf = NULL;

    *out_blocks = NULL;
    cinfo.err = jpeg_std_error(&jerr.pub);
    jerr.pub.error_exit = stego_error_exit;

    if (setjmp(jerr.setjmp_buf)) {
        free(blocks_buf);
        jpeg_destroy_decompress(&cinfo);
        *out_blocks = NULL;
        return -2;
    }

    jpeg_create_decompress(&cinfo);
    jpeg_mem_src(&cinfo, buf, (unsigned long)len);
    if (jpeg_read_header(&cinfo, TRUE) != JPEG_HEADER_OK) {
        jpeg_destroy_decompress(&cinfo);
        return -3;
    }

    int prog = jpeg_has_multiple_scans(&cinfo) ? 1 : 0;
    coef_arrays = jpeg_read_coefficients(&cinfo);
    if (!coef_arrays || cinfo.num_components < 1) {
        jpeg_destroy_decompress(&cinfo);
        return -4;
    }

    jpeg_component_info *comp = &cinfo.comp_info[0];
    int width = (int)cinfo.image_width;
    int height = (int)cinfo.image_height;
    int blocks_w = (width + 7) / 8;
    int blocks_h = (height + 7) / 8;
    if (
        blocks_w <= 0 || blocks_h <= 0 ||
        comp->width_in_blocks == 0 || comp->height_in_blocks == 0 ||
        (JDIMENSION)blocks_w > comp->width_in_blocks ||
        (JDIMENSION)blocks_h > comp->height_in_blocks
    ) {
        jpeg_destroy_decompress(&cinfo);
        return -5;
    }

    size_t total_coeffs = (size_t)blocks_h * (size_t)blocks_w * 64u;
    blocks_buf = (short *)calloc(total_coeffs, sizeof(short));
    if (!blocks_buf) {
        jpeg_destroy_decompress(&cinfo);
        return -6;
    }

    for (int by = 0; by < blocks_h; by++) {
        JBLOCKARRAY row_ptrs = (*cinfo.mem->access_virt_barray)(
            (j_common_ptr)&cinfo,
            coef_arrays[0],
            (JDIMENSION)by,
            (JDIMENSION)1,
            FALSE
        );
        for (int bx = 0; bx < blocks_w; bx++) {
            size_t dst_off = ((size_t)by * (size_t)blocks_w + (size_t)bx) * 64u;
            memcpy(blocks_buf + dst_off, row_ptrs[0][bx], 64u * sizeof(short));
        }
    }

    if (comp->quant_table != NULL) {
        for (int k = 0; k < 64; k++) {
            out_qtable_64[k] = (unsigned short)comp->quant_table->quantval[k];
        }
    } else {
        for (int k = 0; k < 64; k++) {
            out_qtable_64[k] = 16;
        }
    }

    *out_width = width;
    *out_height = height;
    *out_blocks_h = blocks_h;
    *out_blocks_w = blocks_w;
    *out_progressive = prog;
    *out_blocks = blocks_buf;

    jpeg_finish_decompress(&cinfo);
    jpeg_destroy_decompress(&cinfo);
    return 0;
}

void stego_free(void *ptr) {
    free(ptr);
}
