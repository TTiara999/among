# docx-layout-patch.py — docx 排版补丁（2026-11-19 P1 收编自 DocumentServer 审计实测）
# 用法: python -I docx-layout-patch.py <writeup.docx>
# 作用: 表格行加 <w:cantSplit/> 防跨页拆行; 含图片段落加 <w:keepNext/> 保图与图注同页。
# 路线: new_doc.js 产 docx 后必跑本补丁再转 PDF; 图注用纯文本（单星号整段斜体不被 docx-editor-cn 解析）。
import zipfile, re, os, sys
src = sys.argv[1] if len(sys.argv) > 1 else 'D:/among/dstest/report/writeup.docx'
tmp = src + '.patched.tmp'
zin = zipfile.ZipFile(src)
xml = zin.read('word/document.xml').decode('utf-8')
# 表格行不跨页拆行
xml = re.sub(r'<w:trPr>(?!<w:cantSplit/>)', '<w:trPr><w:cantSplit/>', xml)
xml = re.sub(r'(<w:tr(?:\s[^>]*)?>)(?!<w:trPr>)', r'\1<w:trPr><w:cantSplit/></w:trPr>', xml)
# 含图片的段落 keepNext → 图与图注同页
def fix_para(m):
    para = m.group(0)
    if '<w:drawing' not in para or '<w:keepNext/>' in para:
        return para
    if '<w:pPr>' in para:
        return para.replace('<w:pPr>', '<w:pPr><w:keepNext/>', 1)
    return re.sub(r'(<w:p(?:\s[^>]*)?>)', r'\1<w:pPr><w:keepNext/></w:pPr>', para, count=1)
xml = re.sub(r'<w:p\b[^>]*>.*?</w:p>', fix_para, xml, flags=re.S)
zout = zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED)
for item in zin.infolist():
    data = xml.encode('utf-8') if item.filename == 'word/document.xml' else zin.read(item.filename)
    zout.writestr(item, data)
zout.close(); zin.close(); os.replace(tmp, src)
print('cantSplit:', len(re.findall(r'<w:cantSplit/>', xml)), 'keepNext-on-image:', len(re.findall(r'<w:pPr><w:keepNext/></w:pPr>', xml)))