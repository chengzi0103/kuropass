use std::fs;
use std::path::Path;

pub fn decode_qr_from_bytes(bytes: &[u8]) -> Result<Vec<String>, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("无法解码图片格式: {e}"))?;
    let gray = img.to_luma8();
    let (w, h) = (gray.width() as usize, gray.height() as usize);
    if w == 0 || h == 0 {
        return Err("图片尺寸无效".into());
    }
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        gray.get_pixel(x as u32, y as u32)[0]
    });
    let grids = prepared.detect_grids();
    let mut results = Vec::new();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim().to_string();
            if !trimmed.is_empty() {
                results.push(trimmed);
            }
        }
    }
    if results.is_empty() {
        return Err("未在图片中识别到有效二维码".into());
    }
    Ok(results)
}

pub fn decode_qr_from_file(path: &Path) -> Result<Vec<String>, String> {
    let bytes = fs::read(path).map_err(|e| format!("读取图片文件失败: {e}"))?;
    decode_qr_from_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_image_returns_error() {
        let res = decode_qr_from_bytes(b"not-an-image");
        assert!(res.is_err());
    }
}
