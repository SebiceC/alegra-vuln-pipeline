# FIXTURE FICTICIO para el análisis de reachability (no es código real de Alegra).
from fastapi import FastAPI, UploadFile
from pdf_render_lite import render_document

app = FastAPI()


@app.post("/documents/render")
async def render(upload: UploadFile):
    # El usuario sube el documento: las fuentes embebidas llegan sin validar al renderizador.
    content = await upload.read()
    pdf = render_document(content, embed_fonts=True)
    return {"pages": pdf.page_count}
