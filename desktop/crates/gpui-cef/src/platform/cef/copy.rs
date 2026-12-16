//! Copies CEF's shared-texture frames into IOSurfaces this crate owns.
//!
//! CEF draws into a small pool of IOSurfaces that it recycles, and only
//! guarantees a surface for the duration of `on_accelerated_paint`. Holding
//! one past that (as drawing it directly would) keeps it out of the pool;
//! after a dozen or so new sizes during a resize the pool runs dry and CEF
//! stops delivering frames altogether. So each frame is blitted, on the GPU,
//! into a buffer from a pool of our own before the callback returns. At
//! browser sizes that copy takes well under a millisecond.

use core_foundation::{
    base::{CFType, TCFType},
    boolean::CFBoolean,
    dictionary::CFDictionary,
    number::CFNumber,
    string::CFString,
};
use core_video::{
    metal_texture::CVMetalTextureGetTexture,
    metal_texture_cache::CVMetalTextureCache,
    pixel_buffer::{kCVPixelFormatType_32BGRA, CVPixelBuffer, CVPixelBufferKeys},
    pixel_buffer_pool::CVPixelBufferPool,
};
use foreign_types::ForeignTypeRef;

pub(crate) struct SurfaceCopier {
    queue: metal::CommandQueue,
    texture_cache: CVMetalTextureCache,
    /// Our buffers, for one frame size at a time. Replaced when the size
    /// changes; buffers still on screen keep their surfaces alive until gpui
    /// lets go of them.
    pool: Option<((usize, usize), CVPixelBufferPool)>,
}

impl SurfaceCopier {
    pub(crate) fn new() -> Result<Self, String> {
        let device = metal::Device::system_default().ok_or("no Metal device")?;
        let queue = device.new_command_queue();
        let texture_cache = CVMetalTextureCache::new(None, device, None)
            .map_err(|status| format!("CVMetalTextureCacheCreate failed: {status}"))?;
        Ok(Self {
            queue,
            texture_cache,
            pool: None,
        })
    }

    /// Copies a BGRA frame into a buffer of our own. Blocks until the GPU has
    /// finished, so CEF can reuse `source` as soon as this returns.
    pub(crate) fn copy(&mut self, source: &CVPixelBuffer) -> Result<CVPixelBuffer, String> {
        let (width, height) = (source.get_width(), source.get_height());
        let target = self
            .pool_for(width, height)?
            .create_pixel_buffer()
            .map_err(|status| format!("CVPixelBufferPoolCreatePixelBuffer failed: {status}"))?;

        let texture = |buffer: &CVPixelBuffer| {
            self.texture_cache
                .create_texture_from_image(
                    buffer.as_concrete_TypeRef(),
                    None,
                    metal::MTLPixelFormat::BGRA8Unorm,
                    width,
                    height,
                    0,
                )
                .map_err(|status| {
                    format!("CVMetalTextureCacheCreateTextureFromImage failed: {status}")
                })
        };
        let source_texture = texture(source)?;
        let target_texture = texture(&target)?;

        // SAFETY: both CVMetalTextures outlive the command buffer, which is
        // waited on below.
        let (source_metal, target_metal) = unsafe {
            (
                metal::TextureRef::from_ptr(CVMetalTextureGetTexture(
                    source_texture.as_concrete_TypeRef(),
                ) as *mut _),
                metal::TextureRef::from_ptr(CVMetalTextureGetTexture(
                    target_texture.as_concrete_TypeRef(),
                ) as *mut _),
            )
        };

        let command_buffer = self.queue.new_command_buffer();
        let blit = command_buffer.new_blit_command_encoder();
        let origin = metal::MTLOrigin { x: 0, y: 0, z: 0 };
        let size = metal::MTLSize {
            width: width as u64,
            height: height as u64,
            depth: 1,
        };
        blit.copy_from_texture(source_metal, 0, 0, origin, size, target_metal, 0, 0, origin);
        blit.end_encoding();
        command_buffer.commit();
        command_buffer.wait_until_completed();

        drop((source_texture, target_texture));
        // Otherwise the cache keeps CEF's surface marked in use.
        self.texture_cache.flush(0);
        Ok(target)
    }

    fn pool_for(&mut self, width: usize, height: usize) -> Result<&CVPixelBufferPool, String> {
        if self.pool.as_ref().map(|(size, _)| *size) != Some((width, height)) {
            let number = |value: i64| CFNumber::from(value).as_CFType();
            let attributes: CFDictionary<CFString, CFType> = CFDictionary::from_CFType_pairs(&[
                (
                    CVPixelBufferKeys::PixelFormatType.into(),
                    number(kCVPixelFormatType_32BGRA as i64),
                ),
                (CVPixelBufferKeys::Width.into(), number(width as i64)),
                (CVPixelBufferKeys::Height.into(), number(height as i64)),
                // IOSurface-backed, so gpui's texture cache can map it.
                (
                    CVPixelBufferKeys::IOSurfaceProperties.into(),
                    CFDictionary::<CFString, CFType>::from_CFType_pairs(&[]).as_CFType(),
                ),
                (
                    CVPixelBufferKeys::MetalCompatibility.into(),
                    CFBoolean::true_value().as_CFType(),
                ),
            ]);
            let pool = CVPixelBufferPool::new(None, Some(&attributes))
                .map_err(|status| format!("CVPixelBufferPoolCreate failed: {status}"))?;
            self.pool = Some(((width, height), pool));
        }
        Ok(&self.pool.as_ref().expect("set above").1)
    }
}
