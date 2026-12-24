//! Native macOS Apple VideoToolbox Hardware H.264 Encoder & Decoder.
//!
//! Offloads 640×360 @ 30 fps H.264 encoding & decoding straight onto Apple Silicon / Intel
//! hardware media engines via `VideoToolbox.framework`, `CoreMedia.framework`,
//! `CoreVideo.framework`, and `CoreFoundation.framework` (zero external libraries).
//!
//! Strict low-latency configuration:
//! - `kVTCompressionPropertyKey_RealTime = true`
//! - `kVTCompressionPropertyKey_AllowFrameReordering = false` (0 B-frames, zero reorder delay)
//! - `kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel`
//! - Emits & consumes standard **H.264 Annex-B** (`00 00 00 01`) bitstreams for full
//!   cross-platform interoperability with Windows & Linux peers.

#![cfg(target_os = "macos")]
#![allow(non_camel_case_types, non_upper_case_globals, dead_code)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use crate::video::codec::{
    CodecBackend, H264VideoDecoder, H264VideoEncoder, OpenH264Decoder, split_annex_b_nals,
};

type OSStatus = i32;
type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFBooleanRef = *const c_void;
type CFNumberRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFMutableDictionaryRef = *mut c_void;
type CFIndex = isize;
type FourCharCode = u32;
type OSType = FourCharCode;

type VTCompressionSessionRef = *mut c_void;
type VTDecompressionSessionRef = *mut c_void;
type CVPixelBufferRef = *mut c_void;
type CVImageBufferRef = *mut c_void;
type CMSampleBufferRef = *mut c_void;
type CMBlockBufferRef = *mut c_void;
type CMFormatDescriptionRef = *const c_void;
type CMVideoFormatDescriptionRef = *const c_void;
type VTEncodeInfoFlags = u32;
type VTDecodeFrameFlags = u32;
type VTDecodeInfoFlags = u32;

const kCMVideoCodecType_H264: FourCharCode = 0x6176_6331; // 'avc1'
const kCVPixelFormatType_32BGRA: OSType = 0x4247_5241; // 'BGRA'
const kCFNumberSInt32Type: CFIndex = 3;
const kCFNumberFloat64Type: CFIndex = 6;
const kCVPixelBufferLock_ReadOnly: u64 = 1;
const kCMBlockBufferAssureMemoryNowFlag: u32 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

const kCMTimeFlags_Valid: u32 = 1;
const kCMTimeInvalid: CMTime = CMTime {
    value: 0,
    timescale: 0,
    flags: 0,
    epoch: 0,
};

#[repr(C)]
struct CMSampleTimingInfo {
    duration: CMTime,
    presentation_time_stamp: CMTime,
    decode_time_stamp: CMTime,
}

type VTCompressionOutputCallback = extern "C" fn(
    output_callback_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: OSStatus,
    info_flags: VTEncodeInfoFlags,
    sample_buffer: CMSampleBufferRef,
);

type VTDecompressionOutputCallback = extern "C" fn(
    decompression_output_ref_con: *mut c_void,
    source_frame_ref_con: *mut c_void,
    status: OSStatus,
    info_flags: VTDecodeInfoFlags,
    image_buffer: CVImageBufferRef,
    presentation_time_stamp: CMTime,
    presentation_duration: CMTime,
);

#[repr(C)]
struct VTDecompressionOutputCallbackRecord {
    decompression_output_callback: VTDecompressionOutputCallback,
    decompression_output_ref_con: *mut c_void,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;
    static kCFAllocatorNull: CFAllocatorRef;
    static kCFBooleanTrue: CFBooleanRef;
    static kCFBooleanFalse: CFBooleanRef;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFRelease(cf: CFTypeRef);
    fn CFNumberCreate(
        allocator: CFAllocatorRef,
        the_type: CFIndex,
        value_ptr: *const c_void,
    ) -> CFNumberRef;
    fn CFDictionaryCreateMutable(
        allocator: CFAllocatorRef,
        capacity: CFIndex,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFMutableDictionaryRef;
    fn CFDictionarySetValue(
        the_dict: CFMutableDictionaryRef,
        key: *const c_void,
        value: *const c_void,
    );
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    static kCVPixelBufferPixelFormatTypeKey: CFStringRef;
    static kCVPixelBufferWidthKey: CFStringRef;
    static kCVPixelBufferHeightKey: CFStringRef;

    fn CVPixelBufferCreate(
        allocator: CFAllocatorRef,
        width: usize,
        height: usize,
        pixel_format_type: OSType,
        pixel_buffer_attributes: CFDictionaryRef,
        pixel_buffer_out: *mut CVPixelBufferRef,
    ) -> OSStatus;
    fn CVPixelBufferLockBaseAddress(pixel_buffer: CVPixelBufferRef, lock_flags: u64) -> OSStatus;
    fn CVPixelBufferUnlockBaseAddress(pixel_buffer: CVPixelBufferRef, lock_flags: u64) -> OSStatus;
    fn CVPixelBufferGetBaseAddress(pixel_buffer: CVPixelBufferRef) -> *mut u8;
    fn CVPixelBufferGetBytesPerRow(pixel_buffer: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetWidth(pixel_buffer: CVPixelBufferRef) -> usize;
    fn CVPixelBufferGetHeight(pixel_buffer: CVPixelBufferRef) -> usize;
    fn CVPixelBufferRelease(texture: CVPixelBufferRef);
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    fn CMVideoFormatDescriptionCreateFromH264ParameterSets(
        allocator: CFAllocatorRef,
        parameter_set_count: usize,
        parameter_set_pointers: *const *const u8,
        parameter_set_sizes: *const usize,
        nal_unit_header_length: i32,
        format_description_out: *mut CMVideoFormatDescriptionRef,
    ) -> OSStatus;

    fn CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
        video_desc: CMFormatDescriptionRef,
        parameter_set_index: usize,
        parameter_set_pointer_out: *mut *const u8,
        parameter_set_size_out: *mut usize,
        parameter_set_count_out: *mut usize,
        nal_unit_header_length_out: *mut i32,
    ) -> OSStatus;

    fn CMSampleBufferGetFormatDescription(sbuf: CMSampleBufferRef) -> CMFormatDescriptionRef;
    fn CMSampleBufferGetDataBuffer(sbuf: CMSampleBufferRef) -> CMBlockBufferRef;
    fn CMBlockBufferGetDataPointer(
        the_buffer: CMBlockBufferRef,
        offset: usize,
        length_at_offset_out: *mut usize,
        total_length_out: *mut usize,
        data_pointer_out: *mut *mut u8,
    ) -> OSStatus;

    fn CMBlockBufferCreateWithMemoryBlock(
        structure_allocator: CFAllocatorRef,
        memory_block: *mut c_void,
        block_length: usize,
        block_allocator: CFAllocatorRef,
        custom_block_source: *const c_void,
        offset_to_data: usize,
        data_length: usize,
        flags: u32,
        block_buffer_out: *mut CMBlockBufferRef,
    ) -> OSStatus;

    fn CMSampleBufferCreateReady(
        allocator: CFAllocatorRef,
        data_buffer: CMBlockBufferRef,
        format_description: CMFormatDescriptionRef,
        num_samples: CFIndex,
        num_sample_timing_entries: CFIndex,
        sample_timing_array: *const CMSampleTimingInfo,
        num_sample_size_entries: CFIndex,
        sample_size_array: *const usize,
        sample_buffer_out: *mut CMSampleBufferRef,
    ) -> OSStatus;
}

#[link(name = "VideoToolbox", kind = "framework")]
unsafe extern "C" {
    static kVTCompressionPropertyKey_RealTime: CFStringRef;
    static kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef;
    static kVTCompressionPropertyKey_ProfileLevel: CFStringRef;
    static kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel: CFStringRef;
    static kVTCompressionPropertyKey_AverageBitRate: CFStringRef;
    static kVTCompressionPropertyKey_ExpectedFrameRate: CFStringRef;
    static kVTCompressionPropertyKey_MaxKeyFrameInterval: CFStringRef;
    static kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef;

    fn VTCompressionSessionCreate(
        allocator: CFAllocatorRef,
        width: i32,
        height: i32,
        codec_type: FourCharCode,
        encoder_specification: CFDictionaryRef,
        source_image_buffer_attributes: CFDictionaryRef,
        compressed_data_allocator: CFAllocatorRef,
        output_callback: VTCompressionOutputCallback,
        output_callback_ref_con: *mut c_void,
        compression_session_out: *mut VTCompressionSessionRef,
    ) -> OSStatus;
    fn VTSessionSetProperty(
        session: *mut c_void,
        property_key: CFStringRef,
        property_value: CFTypeRef,
    ) -> OSStatus;
    fn VTCompressionSessionPrepareToEncodeFrames(session: VTCompressionSessionRef) -> OSStatus;
    fn VTCompressionSessionEncodeFrame(
        session: VTCompressionSessionRef,
        image_buffer: CVImageBufferRef,
        presentation_time_stamp: CMTime,
        duration: CMTime,
        frame_properties: CFDictionaryRef,
        source_frame_refcon: *mut c_void,
        info_flags_out: *mut VTEncodeInfoFlags,
    ) -> OSStatus;
    fn VTCompressionSessionCompleteFrames(
        session: VTCompressionSessionRef,
        complete_until_presentation_time_stamp: CMTime,
    ) -> OSStatus;
    fn VTCompressionSessionInvalidate(session: VTCompressionSessionRef);

    fn VTDecompressionSessionCreate(
        allocator: CFAllocatorRef,
        video_format_description: CMVideoFormatDescriptionRef,
        video_decoder_specification: CFDictionaryRef,
        destination_image_buffer_attributes: CFDictionaryRef,
        output_callback: *const VTDecompressionOutputCallbackRecord,
        decompression_session_out: *mut VTDecompressionSessionRef,
    ) -> OSStatus;
    fn VTDecompressionSessionDecodeFrame(
        session: VTDecompressionSessionRef,
        sample_buffer: CMSampleBufferRef,
        decode_flags: VTDecodeFrameFlags,
        source_frame_ref_con: *mut c_void,
        info_flags_out: *mut VTDecodeInfoFlags,
    ) -> OSStatus;
    fn VTDecompressionSessionInvalidate(session: VTDecompressionSessionRef);
}

// ============================================================================
// VideoToolbox Hardware H.264 Encoder
// ============================================================================

struct EncodeSink {
    output: Vec<u8>,
}

extern "C" fn vt_encode_output_callback(
    output_callback_ref_con: *mut c_void,
    _source_frame_ref_con: *mut c_void,
    status: OSStatus,
    _info_flags: VTEncodeInfoFlags,
    sample_buffer: CMSampleBufferRef,
) {
    if status != 0 || sample_buffer.is_null() || output_callback_ref_con.is_null() {
        return;
    }

    unsafe {
        let sink = &mut *(output_callback_ref_con as *mut EncodeSink);
        sink.output.clear();

        // Check AVCC data buffer first.
        let data_buf = CMSampleBufferGetDataBuffer(sample_buffer);
        if data_buf.is_null() {
            return;
        }

        let mut total_len: usize = 0;
        let mut data_ptr: *mut u8 = null_mut();
        if CMBlockBufferGetDataPointer(data_buf, 0, null_mut(), &mut total_len, &mut data_ptr) != 0
            || data_ptr.is_null()
            || total_len == 0
        {
            return;
        }
        let avcc_bytes = std::slice::from_raw_parts(data_ptr, total_len);

        // Determine NAL header length & inspect whether this sample contains an IDR slice (type 5).
        let fmt_desc = CMSampleBufferGetFormatDescription(sample_buffer);
        let mut nal_len_size: i32 = 4;
        let mut param_count: usize = 0;
        if !fmt_desc.is_null() {
            let _ = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                fmt_desc,
                0,
                null_mut(),
                null_mut(),
                &mut param_count,
                &mut nal_len_size,
            );
        }
        let hdr_len = (nal_len_size as usize).clamp(1, 4);

        let mut has_idr = false;
        let mut scan = 0usize;
        while scan + hdr_len <= avcc_bytes.len() {
            let nal_len = read_be_len(&avcc_bytes[scan..scan + hdr_len]);
            scan += hdr_len;
            if scan + nal_len > avcc_bytes.len() {
                break;
            }
            if nal_len > 0 && (avcc_bytes[scan] & 0x1F) == 5 {
                has_idr = true;
            }
            scan += nal_len;
        }

        // Prepend Annex-B SPS & PPS parameter sets on every keyframe (IDR).
        if has_idr && !fmt_desc.is_null() {
            for idx in 0..param_count {
                let mut ps_ptr: *const u8 = null();
                let mut ps_len: usize = 0;
                if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                    fmt_desc,
                    idx,
                    &mut ps_ptr,
                    &mut ps_len,
                    null_mut(),
                    null_mut(),
                ) == 0
                    && !ps_ptr.is_null()
                    && ps_len > 0
                {
                    sink.output.extend_from_slice(&[0, 0, 0, 1]);
                    sink.output
                        .extend_from_slice(std::slice::from_raw_parts(ps_ptr, ps_len));
                }
            }
        }

        // Convert length-prefixed AVCC NALUs -> Annex-B (`00 00 00 01`) NALUs.
        let mut pos = 0usize;
        while pos + hdr_len <= avcc_bytes.len() {
            let nal_len = read_be_len(&avcc_bytes[pos..pos + hdr_len]);
            pos += hdr_len;
            if pos + nal_len > avcc_bytes.len() {
                break;
            }
            if nal_len > 0 {
                sink.output.extend_from_slice(&[0, 0, 0, 1]);
                sink.output
                    .extend_from_slice(&avcc_bytes[pos..pos + nal_len]);
            }
            pos += nal_len;
        }
    }
}

#[inline]
fn read_be_len(bytes: &[u8]) -> usize {
    let mut v = 0usize;
    for &b in bytes {
        v = (v << 8) | (b as usize);
    }
    v
}

/// Hardware-accelerated macOS VideoToolbox H.264 encoder.
pub struct VideoToolboxEncoder {
    session: VTCompressionSessionRef,
    sink: Box<EncodeSink>,
    width: usize,
    height: usize,
    fps: i32,
    frame_idx: i64,
}

// Safety: `VideoToolboxEncoder` owns its `VTCompressionSessionRef` exclusively and is only used
// from one dedicated `video_tx` capture thread at a time.
unsafe impl Send for VideoToolboxEncoder {}

impl VideoToolboxEncoder {
    pub fn new(
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
        keyframe_interval: u32,
    ) -> Result<Self, String> {
        unsafe {
            let mut sink = Box::new(EncodeSink {
                output: Vec::with_capacity(64 * 1024),
            });
            let sink_ptr = (&mut *sink as *mut EncodeSink) as *mut c_void;

            // Source pixel buffer attributes: 32BGRA so VideoToolbox converts BGRA->NV12 in silicon.
            let src_attrs = CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                3,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            let pix_fmt = kCVPixelFormatType_32BGRA as i32;
            let cf_fmt = CFNumberCreate(
                kCFAllocatorDefault,
                kCFNumberSInt32Type,
                (&pix_fmt as *const i32) as *const c_void,
            );
            let w_i32 = width as i32;
            let h_i32 = height as i32;
            let cf_w = CFNumberCreate(
                kCFAllocatorDefault,
                kCFNumberSInt32Type,
                (&w_i32 as *const i32) as *const c_void,
            );
            let cf_h = CFNumberCreate(
                kCFAllocatorDefault,
                kCFNumberSInt32Type,
                (&h_i32 as *const i32) as *const c_void,
            );
            CFDictionarySetValue(src_attrs, kCVPixelBufferPixelFormatTypeKey, cf_fmt);
            CFDictionarySetValue(src_attrs, kCVPixelBufferWidthKey, cf_w);
            CFDictionarySetValue(src_attrs, kCVPixelBufferHeightKey, cf_h);

            let mut session: VTCompressionSessionRef = null_mut();
            let status = VTCompressionSessionCreate(
                kCFAllocatorDefault,
                w_i32,
                h_i32,
                kCMVideoCodecType_H264,
                null(),
                src_attrs,
                kCFAllocatorDefault,
                vt_encode_output_callback,
                sink_ptr,
                &mut session,
            );

            CFRelease(cf_fmt);
            CFRelease(cf_w);
            CFRelease(cf_h);
            CFRelease(src_attrs);

            if status != 0 || session.is_null() {
                return Err(format!(
                    "VTCompressionSessionCreate failed (status={status})"
                ));
            }

            // Configure strictly for zero-reorder real-time ultra-low-latency streaming.
            let _ =
                VTSessionSetProperty(session, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
            let _ = VTSessionSetProperty(
                session,
                kVTCompressionPropertyKey_AllowFrameReordering,
                kCFBooleanFalse,
            );
            let _ = VTSessionSetProperty(
                session,
                kVTCompressionPropertyKey_ProfileLevel,
                kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel,
            );

            let br_i32 = bitrate_bps as i32;
            let cf_br = CFNumberCreate(
                kCFAllocatorDefault,
                kCFNumberSInt32Type,
                (&br_i32 as *const i32) as *const c_void,
            );
            let _ = VTSessionSetProperty(session, kVTCompressionPropertyKey_AverageBitRate, cf_br);
            CFRelease(cf_br);

            let fps_f64 = fps as f64;
            let cf_fps = CFNumberCreate(
                kCFAllocatorDefault,
                kCFNumberFloat64Type,
                (&fps_f64 as *const f64) as *const c_void,
            );
            let _ =
                VTSessionSetProperty(session, kVTCompressionPropertyKey_ExpectedFrameRate, cf_fps);
            CFRelease(cf_fps);

            let kfi_i32 = keyframe_interval as i32;
            let cf_kfi = CFNumberCreate(
                kCFAllocatorDefault,
                kCFNumberSInt32Type,
                (&kfi_i32 as *const i32) as *const c_void,
            );
            let _ = VTSessionSetProperty(
                session,
                kVTCompressionPropertyKey_MaxKeyFrameInterval,
                cf_kfi,
            );
            CFRelease(cf_kfi);

            let prep = VTCompressionSessionPrepareToEncodeFrames(session);
            if prep != 0 {
                VTCompressionSessionInvalidate(session);
                CFRelease(session);
                return Err(format!(
                    "VTCompressionSessionPrepareToEncodeFrames failed ({prep})"
                ));
            }

            Ok(Self {
                session,
                sink,
                width: width as usize,
                height: height as usize,
                fps: fps as i32,
                frame_idx: 0,
            })
        }
    }
}

impl Drop for VideoToolboxEncoder {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                VTCompressionSessionInvalidate(self.session);
                CFRelease(self.session);
                self.session = null_mut();
            }
        }
    }
}

impl H264VideoEncoder for VideoToolboxEncoder {
    fn backend(&self) -> CodecBackend {
        CodecBackend::VideoToolboxHw
    }

    fn encode_rgba(
        &mut self,
        rgba: &[u8],
        width: usize,
        height: usize,
        force_keyframe: bool,
    ) -> Result<Vec<u8>, String> {
        if width != self.width || height != self.height || rgba.len() != width * height * 4 {
            return Err("frame dimension mismatch for VideoToolboxEncoder".to_string());
        }

        unsafe {
            let mut pixel_buf: CVPixelBufferRef = null_mut();
            let st = CVPixelBufferCreate(
                kCFAllocatorDefault,
                width,
                height,
                kCVPixelFormatType_32BGRA,
                null(),
                &mut pixel_buf,
            );
            if st != 0 || pixel_buf.is_null() {
                return Err(format!("CVPixelBufferCreate failed ({st})"));
            }

            // Copy RGBA8 -> 32BGRA row by row respecting `bytes_per_row` alignment.
            CVPixelBufferLockBaseAddress(pixel_buf, 0);
            let base = CVPixelBufferGetBaseAddress(pixel_buf);
            let stride = CVPixelBufferGetBytesPerRow(pixel_buf);
            if !base.is_null() && stride >= width * 4 {
                for y in 0..height {
                    let src_row = &rgba[y * width * 4..(y + 1) * width * 4];
                    let dst_row = std::slice::from_raw_parts_mut(base.add(y * stride), width * 4);
                    for x in 0..width {
                        let i = x * 4;
                        dst_row[i] = src_row[i + 2]; // B
                        dst_row[i + 1] = src_row[i + 1]; // G
                        dst_row[i + 2] = src_row[i]; // R
                        dst_row[i + 3] = 255; // A
                    }
                }
            }
            CVPixelBufferUnlockBaseAddress(pixel_buf, 0);

            let frame_props = if force_keyframe {
                let dict = CFDictionaryCreateMutable(
                    kCFAllocatorDefault,
                    1,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                );
                CFDictionarySetValue(dict, kVTEncodeFrameOptionKey_ForceKeyFrame, kCFBooleanTrue);
                dict
            } else {
                null_mut()
            };

            let pts = CMTime {
                value: self.frame_idx,
                timescale: self.fps.max(1),
                flags: kCMTimeFlags_Valid,
                epoch: 0,
            };
            self.frame_idx += 1;
            self.sink.output.clear();

            let enc_st = VTCompressionSessionEncodeFrame(
                self.session,
                pixel_buf,
                pts,
                kCMTimeInvalid,
                frame_props as CFDictionaryRef,
                null_mut(),
                null_mut(),
            );
            if !frame_props.is_null() {
                CFRelease(frame_props);
            }
            CVPixelBufferRelease(pixel_buf);

            if enc_st != 0 {
                return Err(format!("VTCompressionSessionEncodeFrame failed ({enc_st})"));
            }

            // Wait synchronously for this zero-B-frame access unit to emit into `sink.output`.
            let _ = VTCompressionSessionCompleteFrames(self.session, kCMTimeInvalid);
            Ok(self.sink.output.clone())
        }
    }
}

// ============================================================================
// VideoToolbox Hardware H.264 Decoder (with automatic OpenH264 fallback)
// ============================================================================

struct DecodeSink {
    frame: Option<(usize, usize, Vec<u8>)>,
}

extern "C" fn vt_decode_output_callback(
    decompression_output_ref_con: *mut c_void,
    _source_frame_ref_con: *mut c_void,
    status: OSStatus,
    _info_flags: VTDecodeInfoFlags,
    image_buffer: CVImageBufferRef,
    _pts: CMTime,
    _duration: CMTime,
) {
    if status != 0 || image_buffer.is_null() || decompression_output_ref_con.is_null() {
        return;
    }

    unsafe {
        let sink = &mut *(decompression_output_ref_con as *mut DecodeSink);
        CVPixelBufferLockBaseAddress(image_buffer, kCVPixelBufferLock_ReadOnly);
        let width = CVPixelBufferGetWidth(image_buffer);
        let height = CVPixelBufferGetHeight(image_buffer);
        let stride = CVPixelBufferGetBytesPerRow(image_buffer);
        let base = CVPixelBufferGetBaseAddress(image_buffer);

        if !base.is_null() && width > 0 && height > 0 && stride >= width * 4 {
            let mut rgba = vec![255u8; width * height * 4];
            for y in 0..height {
                let src_row = std::slice::from_raw_parts(base.add(y * stride), width * 4);
                let dst_row = &mut rgba[y * width * 4..(y + 1) * width * 4];
                for x in 0..width {
                    let i = x * 4;
                    dst_row[i] = src_row[i + 2]; // R
                    dst_row[i + 1] = src_row[i + 1]; // G
                    dst_row[i + 2] = src_row[i]; // B
                    dst_row[i + 3] = 255; // A
                }
            }
            sink.frame = Some((width, height, rgba));
        }

        CVPixelBufferUnlockBaseAddress(image_buffer, kCVPixelBufferLock_ReadOnly);
    }
}

/// Hardware-accelerated macOS VideoToolbox H.264 decoder (consumes standard Annex-B streams).
/// Automatically falls back to OpenH264 if hardware decompression fails on any frame.
pub struct VideoToolboxDecoder {
    session: VTDecompressionSessionRef,
    format_desc: CMVideoFormatDescriptionRef,
    sps: Vec<u8>,
    pps: Vec<u8>,
    sink: Box<DecodeSink>,
    fallback: Option<OpenH264Decoder>,
    using_fallback: bool,
}

unsafe impl Send for VideoToolboxDecoder {}

impl VideoToolboxDecoder {
    pub fn new() -> Self {
        Self {
            session: null_mut(),
            format_desc: null(),
            sps: Vec::new(),
            pps: Vec::new(),
            sink: Box::new(DecodeSink { frame: None }),
            fallback: None,
            using_fallback: false,
        }
    }

    fn teardown_session(&mut self) {
        unsafe {
            if !self.session.is_null() {
                VTDecompressionSessionInvalidate(self.session);
                CFRelease(self.session);
                self.session = null_mut();
            }
            if !self.format_desc.is_null() {
                CFRelease(self.format_desc);
                self.format_desc = null();
            }
        }
    }

    fn rebuild_session(&mut self) -> Result<(), String> {
        self.teardown_session();
        if self.sps.is_empty() || self.pps.is_empty() {
            return Err("missing SPS/PPS".to_string());
        }

        unsafe {
            let ptrs = [self.sps.as_ptr(), self.pps.as_ptr()];
            let sizes = [self.sps.len(), self.pps.len()];
            let mut fmt_desc: CMVideoFormatDescriptionRef = null();
            let st = CMVideoFormatDescriptionCreateFromH264ParameterSets(
                kCFAllocatorDefault,
                2,
                ptrs.as_ptr(),
                sizes.as_ptr(),
                4,
                &mut fmt_desc,
            );
            if st != 0 || fmt_desc.is_null() {
                return Err(format!(
                    "CMVideoFormatDescriptionCreateFromH264ParameterSets failed ({st})"
                ));
            }

            let dst_attrs = CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                1,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            let pix_fmt = kCVPixelFormatType_32BGRA as i32;
            let cf_fmt = CFNumberCreate(
                kCFAllocatorDefault,
                kCFNumberSInt32Type,
                (&pix_fmt as *const i32) as *const c_void,
            );
            CFDictionarySetValue(dst_attrs, kCVPixelBufferPixelFormatTypeKey, cf_fmt);

            let cb_rec = VTDecompressionOutputCallbackRecord {
                decompression_output_callback: vt_decode_output_callback,
                decompression_output_ref_con: (&mut *self.sink as *mut DecodeSink) as *mut c_void,
            };

            let mut session: VTDecompressionSessionRef = null_mut();
            let dst_st = VTDecompressionSessionCreate(
                kCFAllocatorDefault,
                fmt_desc,
                null(),
                dst_attrs,
                &cb_rec,
                &mut session,
            );

            CFRelease(cf_fmt);
            CFRelease(dst_attrs);

            if dst_st != 0 || session.is_null() {
                CFRelease(fmt_desc);
                return Err(format!("VTDecompressionSessionCreate failed ({dst_st})"));
            }

            self.format_desc = fmt_desc;
            self.session = session;
            Ok(())
        }
    }
}

impl Default for VideoToolboxDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for VideoToolboxDecoder {
    fn drop(&mut self) {
        self.teardown_session();
    }
}

impl H264VideoDecoder for VideoToolboxDecoder {
    fn backend(&self) -> CodecBackend {
        if self.using_fallback {
            CodecBackend::OpenH264Sw
        } else {
            CodecBackend::VideoToolboxHw
        }
    }

    fn decode_annex_b(
        &mut self,
        annex_b: &[u8],
    ) -> Result<Option<(usize, usize, Vec<u8>)>, String> {
        if self.using_fallback {
            if let Some(fb) = self.fallback.as_mut() {
                return fb.decode_annex_b(annex_b);
            }
            return Ok(None);
        }

        let nals = split_annex_b_nals(annex_b);
        if nals.is_empty() {
            return Ok(None);
        }

        let mut params_changed = false;
        let mut avcc_payload = Vec::with_capacity(annex_b.len() + 16);

        for nal in nals {
            if nal.is_empty() {
                continue;
            }
            let nal_type = nal[0] & 0x1F;
            match nal_type {
                7 => {
                    if self.sps.as_slice() != nal {
                        self.sps.clear();
                        self.sps.extend_from_slice(nal);
                        params_changed = true;
                    }
                }
                8 => {
                    if self.pps.as_slice() != nal {
                        self.pps.clear();
                        self.pps.extend_from_slice(nal);
                        params_changed = true;
                    }
                }
                1..=5 => {
                    // VCL slice NAL unit -> write 4-byte big-endian AVCC length prefix + payload.
                    avcc_payload.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                    avcc_payload.extend_from_slice(nal);
                }
                _ => {
                    // Ignore SEI / AUD / filler NAL units cleanly.
                }
            }
        }

        if (params_changed || self.session.is_null())
            && !self.sps.is_empty()
            && !self.pps.is_empty()
            && let Err(e) = self.rebuild_session()
        {
            tracing::warn!("VideoToolbox HW decoder init failed ({e}); switching to OpenH264 CPU");
            self.using_fallback = true;
            self.fallback = OpenH264Decoder::new().ok();
            if let Some(fb) = self.fallback.as_mut() {
                return fb.decode_annex_b(annex_b);
            }
            return Err(e);
        }

        if self.session.is_null() || avcc_payload.is_empty() {
            return Ok(None);
        }

        unsafe {
            let mut block_buf: CMBlockBufferRef = null_mut();
            let b_st = CMBlockBufferCreateWithMemoryBlock(
                kCFAllocatorDefault,
                avcc_payload.as_mut_ptr() as *mut c_void,
                avcc_payload.len(),
                kCFAllocatorNull, // Rust Vec owns the memory for this synchronous call.
                null(),
                0,
                avcc_payload.len(),
                kCMBlockBufferAssureMemoryNowFlag,
                &mut block_buf,
            );
            if b_st != 0 || block_buf.is_null() {
                return Err(format!(
                    "CMBlockBufferCreateWithMemoryBlock failed ({b_st})"
                ));
            }

            let sample_size = avcc_payload.len();
            let mut sample_buf: CMSampleBufferRef = null_mut();
            let s_st = CMSampleBufferCreateReady(
                kCFAllocatorDefault,
                block_buf,
                self.format_desc,
                1,
                0,
                null(),
                1,
                &sample_size,
                &mut sample_buf,
            );
            CFRelease(block_buf);
            if s_st != 0 || sample_buf.is_null() {
                return Err(format!("CMSampleBufferCreateReady failed ({s_st})"));
            }

            self.sink.frame = None;
            // decodeFlags = 0 -> synchronous decode (completes before returning, zero extra frame lag!).
            let d_st = VTDecompressionSessionDecodeFrame(
                self.session,
                sample_buf,
                0,
                null_mut(),
                null_mut(),
            );
            CFRelease(sample_buf);

            if d_st != 0 {
                return Err(format!("VTDecompressionSessionDecodeFrame failed ({d_st})"));
            }

            Ok(self.sink.frame.take())
        }
    }
}
