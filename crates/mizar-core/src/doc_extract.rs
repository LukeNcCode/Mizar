use std::collections::HashMap;
use std::io::{Cursor, Read};

/// Maximum document byte size processed in-RAM for text extraction & indexing (64 MiB).
pub const MAX_RICH_DOC_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum uncompressed bytes read from any single inner XML entry inside `.docx`/`.xlsx`/`.pptx` (16 MiB).
const MAX_INNER_XML_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum extracted UTF-8 bytes returned per document (8 MiB).
const MAX_EXTRACTED_TEXT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum decompressed PDF page stream memory passed to `lopdf::extract_text_with_limit` (32 MiB).
const MAX_PDF_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
/// Maximum PDF pages scanned per document to guard against pathological page-count DoS.
const MAX_PDF_PAGES: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RichDocKind {
    WordDocx,
    ExcelXlsx,
    PowerPointPptx,
    Pdf,
}

impl RichDocKind {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::WordDocx => "Word 文档",
            Self::ExcelXlsx => "Excel 表格",
            Self::PowerPointPptx => "PPT 演示",
            Self::Pdf => "PDF 文档",
        }
    }
}

/// Detects whether an archive path is a supported rich document (`.docx`, `.xlsx`, `.pptx`, `.pdf`).
pub fn detect_rich_doc(path: &str) -> Option<RichDocKind> {
    let ext = path.rsplit('.').next()?.to_ascii_lowercase();
    if path.ends_with(&format!(".{ext}")) || path.to_ascii_lowercase().ends_with(&format!(".{ext}")) {
        match ext.as_str() {
            "docx" => Some(RichDocKind::WordDocx),
            "xlsx" => Some(RichDocKind::ExcelXlsx),
            "pptx" => Some(RichDocKind::PowerPointPptx),
            "pdf" => Some(RichDocKind::Pdf),
            _ => None,
        }
    } else {
        None
    }
}

/// Returns true if the archive path is a rich document whose text can be extracted & indexed.
pub fn is_rich_document(path: &str) -> bool {
    detect_rich_doc(path).is_some()
}

/// Returns true if the archive path is a supported raster image for zero-disk in-RAM viewing.
pub fn is_image_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    matches!(
        lower.rsplit('.').next(),
        Some("png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico")
    ) && lower.contains('.')
}

/// Returns true if the file is an Office or PDF document suitable for native-app viewing.
pub fn is_native_office_or_pdf(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    matches!(
        lower.rsplit('.').next(),
        Some(
            "docx"
                | "doc"
                | "xlsx"
                | "xls"
                | "pptx"
                | "ppt"
                | "pdf"
                | "wps"
                | "et"
                | "dps"
                | "rtf"
                | "odt"
                | "ods"
                | "odp"
        )
    ) && lower.contains('.')
}

/// Extracts clean, line-oriented UTF-8 text from `.docx`, `.xlsx`, `.pptx`, or `.pdf` strictly in RAM.
/// Returns `None` if unsupported, empty, encrypted-inner-PDF, or malformed (never panics).
pub fn extract_document_text(path: &str, data: &[u8]) -> Option<String> {
    let kind = detect_rich_doc(path)?;
    if data.is_empty() || data.len() as u64 > MAX_RICH_DOC_BYTES {
        return None;
    }
    let res = std::panic::catch_unwind(|| match kind {
        RichDocKind::WordDocx => extract_docx(data),
        RichDocKind::ExcelXlsx => extract_xlsx(data),
        RichDocKind::PowerPointPptx => extract_pptx(data),
        RichDocKind::Pdf => extract_pdf(data),
    });
    match res {
        Ok(Some(mut s)) => {
            if s.len() > MAX_EXTRACTED_TEXT_BYTES {
                let mut cut = MAX_EXTRACTED_TEXT_BYTES;
                while cut > 0 && !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                s.truncate(cut);
            }
            if s.trim().is_empty() {
                None
            } else {
                Some(s)
            }
        }
        _ => None,
    }
}

fn read_zip_entry_limited(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    name: &str,
) -> Option<String> {
    let entry = archive.by_name(name).ok()?;
    let mut buf = Vec::new();
    let mut limited = entry.take(MAX_INNER_XML_BYTES + 1);
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_INNER_XML_BYTES {
        buf.truncate(MAX_INNER_XML_BYTES as usize);
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_end) = input[i..].find(';') {
                let ent = &input[i + 1..i + rel_end];
                let decoded: Option<char> = match ent {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)
                    }
                    _ if ent.starts_with('#') => {
                        ent[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += rel_end + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Generic fast streaming XML scanner for Word (`w:t` / `w:p`) and PowerPoint (`a:t` / `a:p`).
fn extract_ooxml_paragraphs(
    xml: &str,
    text_tags: &[&str],
    para_end_tags: &[&str],
    break_tags: &[&str],
    tab_tags: &[&str],
    cell_end_tags: &[&str],
    out_lines: &mut Vec<String>,
) {
    let mut cur_para = String::new();
    let mut in_text_tag = false;
    let mut pos = 0usize;
    let bytes = xml.as_bytes();

    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            let Some(rel_gt) = xml[pos..].find('>') else {
                break;
            };
            let raw_tag = &xml[pos + 1..pos + rel_gt];
            pos += rel_gt + 1;

            let trimmed = raw_tag.trim();
            if trimmed.starts_with('!') || trimmed.starts_with('?') {
                continue;
            }
            let is_closing = trimmed.starts_with('/');
            let is_self_closing = trimmed.ends_with('/');
            let name_slice = trimmed
                .trim_start_matches('/')
                .trim_end_matches('/')
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("");

            if !is_closing {
                if text_tags.contains(&name_slice) && !is_self_closing {
                    in_text_tag = true;
                } else if break_tags.contains(&name_slice) {
                    let flushed = cur_para.trim();
                    if !flushed.is_empty() {
                        out_lines.push(flushed.to_string());
                    }
                    cur_para.clear();
                } else if tab_tags.contains(&name_slice) {
                    cur_para.push('\t');
                }
            } else {
                if text_tags.contains(&name_slice) {
                    in_text_tag = false;
                } else if cell_end_tags.contains(&name_slice) {
                    if !cur_para.is_empty() && !cur_para.ends_with('\t') {
                        cur_para.push('\t');
                    }
                } else if para_end_tags.contains(&name_slice) {
                    let flushed = cur_para.trim();
                    if !flushed.is_empty() {
                        out_lines.push(flushed.to_string());
                    }
                    cur_para.clear();
                }
            }
        } else {
            let next_lt = xml[pos..].find('<').map(|d| pos + d).unwrap_or(bytes.len());
            if in_text_tag {
                cur_para.push_str(&decode_xml_entities(&xml[pos..next_lt]));
            }
            pos = next_lt;
        }
    }

    let tail = cur_para.trim();
    if !tail.is_empty() {
        out_lines.push(tail.to_string());
    }
}

fn extract_docx(data: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).ok()?;
    let mut parts: Vec<String> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index(i) {
            let name = f.name().to_string();
            if name == "word/document.xml"
                || (name.starts_with("word/header") && name.ends_with(".xml"))
                || (name.starts_with("word/footer") && name.ends_with(".xml"))
                || name == "word/footnotes.xml"
                || name == "word/endnotes.xml"
                || name == "word/comments.xml"
            {
                parts.push(name);
            }
        }
    }
    // Put main body (`word/document.xml`) first, then headers/footers/notes canonically
    parts.sort_by(|a, b| {
        let a_main = a == "word/document.xml";
        let b_main = b == "word/document.xml";
        b_main.cmp(&a_main).then_with(|| a.cmp(b))
    });

    let mut lines = Vec::new();
    for part in parts {
        if let Some(xml) = read_zip_entry_limited(&mut archive, &part) {
            extract_ooxml_paragraphs(
                &xml,
                &["w:t", "t", "w:delText"],
                &["w:p", "p", "w:tr"],
                &["w:br", "w:cr"],
                &["w:tab"],
                &["w:tc"],
                &mut lines,
            );
            if lines.iter().map(|l| l.len()).sum::<usize>() >= MAX_EXTRACTED_TEXT_BYTES {
                break;
            }
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

fn parse_xml_attr<'a>(tag_inner: &'a str, attr_name: &str) -> Option<&'a str> {
    let needle = format!("{attr_name}=\"");
    if let Some(idx) = tag_inner.find(&needle) {
        let rest = &tag_inner[idx + needle.len()..];
        let end = rest.find('"')?;
        return Some(&rest[..end]);
    }
    let needle_sq = format!("{attr_name}='");
    if let Some(idx) = tag_inner.find(&needle_sq) {
        let rest = &tag_inner[idx + needle_sq.len()..];
        let end = rest.find('\'')?;
        return Some(&rest[..end]);
    }
    None
}

fn parse_xlsx_shared_strings(xml: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let mut in_si = false;
    let mut in_t = false;
    let mut cur = String::new();
    let mut pos = 0usize;
    let bytes = xml.as_bytes();

    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            let Some(rel_gt) = xml[pos..].find('>') else {
                break;
            };
            let trimmed = xml[pos + 1..pos + rel_gt].trim();
            pos += rel_gt + 1;
            if trimmed.starts_with('!') || trimmed.starts_with('?') {
                continue;
            }
            let is_closing = trimmed.starts_with('/');
            let is_self_closing = trimmed.ends_with('/');
            let name = trimmed
                .trim_start_matches('/')
                .trim_end_matches('/')
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            let local = name.rsplit(':').next().unwrap_or(name);

            if !is_closing {
                if local == "si" && !is_self_closing {
                    in_si = true;
                    cur.clear();
                } else if local == "si" && is_self_closing {
                    strings.push(String::new());
                } else if in_si && local == "t" && !is_self_closing {
                    in_t = true;
                }
            } else if local == "t" {
                in_t = false;
            } else if local == "si" {
                in_si = false;
                in_t = false;
                strings.push(std::mem::take(&mut cur));
            }
        } else {
            let next_lt = xml[pos..].find('<').map(|d| pos + d).unwrap_or(bytes.len());
            if in_si && in_t {
                cur.push_str(&decode_xml_entities(&xml[pos..next_lt]));
            }
            pos = next_lt;
        }
    }
    strings
}

fn parse_xlsx_sheet_names(workbook_xml: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = workbook_xml[pos..].find('<') {
        let start = pos + rel;
        let Some(rel_gt) = workbook_xml[start..].find('>') else {
            break;
        };
        let inner = workbook_xml[start + 1..start + rel_gt].trim();
        pos = start + rel_gt + 1;
        let tag = inner
            .trim_start_matches('/')
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        let local = tag.rsplit(':').next().unwrap_or(tag);
        if !inner.starts_with('/') && local == "sheet" {
            if let Some(n) = parse_xml_attr(inner, "name") {
                names.push(decode_xml_entities(n));
            }
        }
    }
    names
}

fn extract_numeric_suffix(path: &str) -> usize {
    let stem = path
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .trim_end_matches(".xml");
    let digits: String = stem.chars().rev().take_while(|c| c.is_ascii_digit()).collect();
    digits.chars().rev().collect::<String>().parse().unwrap_or(usize::MAX)
}

fn extract_xlsx(data: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).ok()?;
    let shared_strings = read_zip_entry_limited(&mut archive, "xl/sharedStrings.xml")
        .map(|xml| parse_xlsx_shared_strings(&xml))
        .unwrap_or_default();
    let sheet_names = read_zip_entry_limited(&mut archive, "xl/workbook.xml")
        .map(|xml| parse_xlsx_sheet_names(&xml))
        .unwrap_or_default();

    let mut sheets: Vec<String> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index(i) {
            let name = f.name().to_string();
            if name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml") {
                sheets.push(name);
            }
        }
    }
    sheets.sort_by_key(|p| extract_numeric_suffix(p));

    let mut out_lines = Vec::new();
    let mut total_bytes = 0usize;

    for (idx, sheet_path) in sheets.iter().enumerate() {
        let Some(xml) = read_zip_entry_limited(&mut archive, sheet_path) else {
            continue;
        };
        let label = sheet_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("Sheet{}", idx + 1));
        let mut sheet_rows: Vec<String> = Vec::new();

        let mut in_row = false;
        let mut cur_row: Vec<String> = Vec::new();
        let mut cell_type = String::new();
        let mut in_v = false;
        let mut in_is_t = false;
        let mut cur_val = String::new();
        let mut pos = 0usize;
        let bytes = xml.as_bytes();

        while pos < bytes.len() {
            if bytes[pos] == b'<' {
                let Some(rel_gt) = xml[pos..].find('>') else {
                    break;
                };
                let trimmed = xml[pos + 1..pos + rel_gt].trim();
                pos += rel_gt + 1;
                if trimmed.starts_with('!') || trimmed.starts_with('?') {
                    continue;
                }
                let is_closing = trimmed.starts_with('/');
                let is_self_closing = trimmed.ends_with('/');
                let tag = trimmed
                    .trim_start_matches('/')
                    .trim_end_matches('/')
                    .split(|c: char| c.is_ascii_whitespace())
                    .next()
                    .unwrap_or("");
                let local = tag.rsplit(':').next().unwrap_or(tag);

                if !is_closing {
                    if local == "row" && !is_self_closing {
                        in_row = true;
                        cur_row.clear();
                    } else if in_row && local == "c" && !is_self_closing {
                        cell_type = parse_xml_attr(trimmed, "t").unwrap_or("").to_string();
                        cur_val.clear();
                    } else if in_row && local == "v" && !is_self_closing {
                        in_v = true;
                        cur_val.clear();
                    } else if in_row && local == "t" && !is_self_closing {
                        in_is_t = true;
                    }
                } else if local == "v" {
                    in_v = false;
                } else if local == "t" {
                    in_is_t = false;
                } else if local == "c" {
                    in_v = false;
                    in_is_t = false;
                    let resolved = if cell_type == "s" {
                        cur_val
                            .trim()
                            .parse::<usize>()
                            .ok()
                            .and_then(|si| shared_strings.get(si))
                            .cloned()
                            .unwrap_or_default()
                    } else if cell_type == "b" {
                        if cur_val.trim() == "1" {
                            "TRUE".to_string()
                        } else {
                            "FALSE".to_string()
                        }
                    } else {
                        cur_val.clone()
                    };
                    let cleaned = resolved.replace(['\r', '\n'], " ");
                    let t = cleaned.trim();
                    if !t.is_empty() {
                        cur_row.push(t.to_string());
                    }
                    cur_val.clear();
                    cell_type.clear();
                } else if local == "row" {
                    in_row = false;
                    if !cur_row.is_empty() {
                        let line = cur_row.join("\t");
                        total_bytes += line.len() + 1;
                        sheet_rows.push(line);
                        if total_bytes >= MAX_EXTRACTED_TEXT_BYTES {
                            break;
                        }
                    }
                }
            } else {
                let next_lt = xml[pos..].find('<').map(|d| pos + d).unwrap_or(bytes.len());
                if in_v || in_is_t {
                    cur_val.push_str(&decode_xml_entities(&xml[pos..next_lt]));
                }
                pos = next_lt;
            }
        }

        if !sheet_rows.is_empty() {
            out_lines.push(format!("[工作表: {label}]"));
            out_lines.extend(sheet_rows);
        }
        if total_bytes >= MAX_EXTRACTED_TEXT_BYTES {
            break;
        }
    }

    if out_lines.is_empty() {
        None
    } else {
        Some(out_lines.join("\n"))
    }
}

fn extract_pptx(data: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).ok()?;
    let mut slides: Vec<(usize, String)> = Vec::new();
    let mut notes: HashMap<usize, String> = HashMap::new();

    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index(i) {
            let name = f.name().to_string();
            if name.starts_with("ppt/slides/slide") && name.ends_with(".xml") {
                slides.push((extract_numeric_suffix(&name), name));
            } else if name.starts_with("ppt/notesSlides/notesSlide") && name.ends_with(".xml") {
                notes.insert(extract_numeric_suffix(&name), name);
            }
        }
    }
    slides.sort_by_key(|(n, _)| *n);

    let mut out_lines = Vec::new();
    let mut total_bytes = 0usize;

    for (idx, slide_path) in slides {
        let mut slide_lines = Vec::new();
        if let Some(xml) = read_zip_entry_limited(&mut archive, &slide_path) {
            extract_ooxml_paragraphs(
                &xml,
                &["a:t", "t"],
                &["a:p", "p"],
                &["a:br"],
                &["a:tab"],
                &["a:tc"],
                &mut slide_lines,
            );
        }
        if let Some(note_path) = notes.get(&idx) {
            if let Some(xml) = read_zip_entry_limited(&mut archive, note_path) {
                let mut note_lines = Vec::new();
                extract_ooxml_paragraphs(
                    &xml,
                    &["a:t", "t"],
                    &["a:p", "p"],
                    &["a:br"],
                    &["a:tab"],
                    &["a:tc"],
                    &mut note_lines,
                );
                if !note_lines.is_empty() {
                    slide_lines.push(format!("[备注] {}", note_lines.join(" ")));
                }
            }
        }
        if !slide_lines.is_empty() {
            out_lines.push(format!("[幻灯片 {idx}]"));
            for l in slide_lines {
                total_bytes += l.len() + 1;
                out_lines.push(l);
            }
        }
        if total_bytes >= MAX_EXTRACTED_TEXT_BYTES {
            break;
        }
    }

    if out_lines.is_empty() {
        None
    } else {
        Some(out_lines.join("\n"))
    }
}

fn extract_pdf(data: &[u8]) -> Option<String> {
    let doc = lopdf::Document::load_mem(data).ok()?;
    if doc.is_encrypted() {
        return None;
    }
    let pages = doc.get_pages();
    if pages.is_empty() {
        return None;
    }

    let mut page_nums: Vec<u32> = pages.keys().copied().collect();
    page_nums.sort_unstable();
    if page_nums.len() > MAX_PDF_PAGES {
        page_nums.truncate(MAX_PDF_PAGES);
    }

    let mut out_lines = Vec::new();
    let mut total_bytes = 0usize;

    for pno in page_nums {
        let Ok(page_text) = doc.extract_text_with_limit(&[pno], MAX_PDF_DECOMPRESSED_BYTES) else {
            continue;
        };
        let cleaned_lines: Vec<String> = page_text
            .lines()
            .map(|l| l.trim().replace('\0', ""))
            .filter(|l| !l.is_empty())
            .collect();
        if !cleaned_lines.is_empty() {
            out_lines.push(format!("[第 {pno} 页]"));
            for l in cleaned_lines {
                total_bytes += l.len() + 1;
                out_lines.push(l);
                if total_bytes >= MAX_EXTRACTED_TEXT_BYTES {
                    break;
                }
            }
        }
        if total_bytes >= MAX_EXTRACTED_TEXT_BYTES {
            break;
        }
    }

    if out_lines.is_empty() {
        None
    } else {
        Some(out_lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::dictionary;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn make_zip_bytes(files: &[(&str, &str)]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            for (name, body) in files {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(body.as_bytes()).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn extracts_docx_xlsx_pptx_and_pdf_in_ram() {
        // 1. DOCX
        let docx = make_zip_bytes(&[(
            "word/document.xml",
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
              <w:body>
                <w:p><w:r><w:t>项目保密协议 &amp; 报价单</w:t></w:r></w:p>
                <w:p><w:r><w:t>核心暗号：Mizar_Docx_2026</w:t></w:r></w:p>
              </w:body>
            </w:document>"#,
        )]);
        let docx_txt = extract_document_text("contract.docx", &docx).unwrap();
        assert!(docx_txt.contains("项目保密协议 & 报价单"));
        assert!(docx_txt.contains("Mizar_Docx_2026"));

        // 2. XLSX
        let xlsx = make_zip_bytes(&[
            (
                "xl/workbook.xml",
                r#"<workbook><sheets><sheet name="财务明细" sheetId="1"/></sheets></workbook>"#,
            ),
            (
                "xl/sharedStrings.xml",
                r#"<sst><si><t>报销人</t></si><si><t>张开阳</t></si></sst>"#,
            ),
            (
                "xl/worksheets/sheet1.xml",
                r#"<worksheet><sheetData>
                    <row r="1"><c t="s"><v>0</v></c><c t="inlineStr"><is><t>金额</t></is></c></row>
                    <row r="2"><c t="s"><v>1</v></c><c><v>98500</v></c></row>
                </sheetData></worksheet>"#,
            ),
        ]);
        let xlsx_txt = extract_document_text("budget.xlsx", &xlsx).unwrap();
        assert!(xlsx_txt.contains("[工作表: 财务明细]"));
        assert!(xlsx_txt.contains("张开阳\t98500"));

        // 3. PPTX
        let pptx = make_zip_bytes(&[(
            "ppt/slides/slide1.xml",
            r#"<p:sld><p:cSld><p:spTree><p:sp><p:txBody>
                <a:p><a:r><a:t>开阳星 v0.2.0 发布会</a:t></a:r></a:p>
            </p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#,
        )]);
        let pptx_txt = extract_document_text("deck.pptx", &pptx).unwrap();
        assert!(pptx_txt.contains("[幻灯片 1]"));
        assert!(pptx_txt.contains("开阳星 v0.2.0 发布会"));

        // 4. Minimal valid PDF generated via lopdf
        let mut doc = lopdf::Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(lopdf::dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let resources_id = doc.add_object(lopdf::dictionary! {
            "Font" => lopdf::dictionary! { "F1" => font_id },
        });
        let content = lopdf::content::Content {
            operations: vec![
                lopdf::content::Operation::new("BT", vec![]),
                lopdf::content::Operation::new(
                    "Tf",
                    vec!["F1".into(), lopdf::Object::Integer(12)],
                ),
                lopdf::content::Operation::new(
                    "Tj",
                    vec![lopdf::Object::string_literal("Mizar PDF Needle 2026")],
                ),
                lopdf::content::Operation::new("ET", vec![]),
            ],
        };
        let content_id = doc.add_object(lopdf::Stream::new(
            lopdf::dictionary! {},
            content.encode().unwrap(),
        ));
        let page_id = doc.add_object(lopdf::dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
            "Resources" => resources_id,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        });
        doc.objects.insert(
            pages_id,
            lopdf::Object::Dictionary(lopdf::dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(lopdf::dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        let mut pdf_bytes = Vec::new();
        doc.save_to(&mut pdf_bytes).unwrap();

        let pdf_txt = extract_document_text("report.pdf", &pdf_bytes).unwrap();
        assert!(pdf_txt.contains("[第 1 页]"));
        assert!(pdf_txt.contains("Mizar PDF Needle 2026"));
    }
}
