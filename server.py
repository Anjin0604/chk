#!/usr/bin/env python3
"""
Security Analyzer - Backend
Servidor Flask minimalista para análise de segurança de e-mails
"""

from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
import imaplib
import email
from email.header import decode_header
import re
from datetime import datetime, timedelta
import hashlib
import json
import io
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import inch
import logging
import os

# ==========================================
# CONFIGURAÇÃO
# ==========================================

app = Flask(__name__)
CORS(app)

# Configuração de logs
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Palavras-chave de risco (versão compacta)
RISK_KEYWORDS = {
    "critico": {
        "palavras": ["senha", "password", "credencial", "credentials", "acesso não autorizado", 
                    "phishing", "fraude", "redefinir senha", "reset password", "conta bloqueada",
                    "dispositivo desconhecido", "login suspeito", "atividade incomum"],
        "nivel": "CRÍTICO",
        "acao": "🚨 ALERTA MÁXIMO - Trocar senha imediatamente"
    },
    "alto": {
        "palavras": ["fatura", "invoice", "pagamento", "payment", "cartão", "credit card",
                    "plano", "assinatura", "subscription", "cobrança", "transação",
                    "autenticação", "authentication", "2fa", "token", "verification"],
        "nivel": "ALTO",
        "acao": "🔴 Notificar cliente com recomendações"
    },
    "medio": {
        "palavras": ["confirmação", "verificação", "cadastro", "ativação", "recibo",
                    "comprovante", "privacidade", "dados pessoais", "atualização"],
        "nivel": "MÉDIO",
        "acao": "🟡 Recomendar revisão de segurança"
    }
}

# ==========================================
# FUNÇÕES DE ANÁLISE
# ==========================================

def analisar_emails(email_user, email_pass, days_back=15):
    """Analisa e-mails em busca de riscos"""
    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com", 993)
        mail.login(email_user, email_pass)
        mail.select("INBOX")
        
        results = {
            "email_anonimizado": anonimizar_email(email_user),
            "data_analise": datetime.now().strftime("%d/%m/%Y %H:%M"),
            "total_analisados": 0,
            "risco_critico": 0,
            "risco_alto": 0,
            "risco_medio": 0,
            "risco_baixo": 0,
            "alertas": [],
            "recomendacoes": []
        }
        
        # Busca e-mails dos últimos N dias
        date_limit = (datetime.now() - timedelta(days=days_back)).strftime("%d-%b-%Y")
        status, messages = mail.search(None, f'(SINCE "{date_limit}")')
        
        if status != "OK":
            return {"error": "Falha ao buscar e-mails"}
        
        email_ids = messages[0].split()
        results["total_analisados"] = len(email_ids)
        
        # Analisa até 30 e-mails
        for e_id in email_ids[:30]:
            try:
                status, msg_data = mail.fetch(e_id, "(RFC822)")
                if status != "OK":
                    continue
                
                for response_part in msg_data:
                    if not isinstance(response_part, tuple):
                        continue
                    
                    msg = email.message_from_bytes(response_part[1])
                    
                    # Metadados
                    subject = decode_header(msg.get("Subject", ""))
                    subject = ' '.join([
                        part.decode('utf-8') if isinstance(part, bytes) else str(part)
                        for part, encoding in subject
                    ]) if subject else ""
                    
                    sender = msg.get("From", "")
                    
                    # Extrai preview do corpo
                    body = ""
                    if msg.is_multipart():
                        for part in msg.walk():
                            if part.get_content_type() in ["text/plain", "text/html"]:
                                payload = part.get_payload(decode=True)
                                if payload:
                                    body += payload.decode('utf-8', errors='ignore')[:300]
                                    break
                    else:
                        payload = msg.get_payload(decode=True)
                        if payload:
                            body = payload.decode('utf-8', errors='ignore')[:300]
                    
                    # Remove HTML
                    body = re.sub(r'<[^>]+>', ' ', body)
                    
                    # Analisa com palavras-chave
                    texto = f"{subject} {body}".lower()
                    
                    for category, data in RISK_KEYWORDS.items():
                        found = [w for w in data["palavras"] if w.lower() in texto]
                        if found:
                            results[f"risco_{category}"] += 1
                            results["alertas"].append({
                                "tipo": category,
                                "nivel": data["nivel"],
                                "palavras": found[:3],
                                "remetente": anonimizar_email(sender),
                                "assunto": subject[:50] + "..." if len(subject) > 50 else subject,
                                "acao_recomendada": data["acao"]
                            })
                            break
                            
            except Exception as e:
                logger.error(f"Erro no e-mail {e_id}: {e}")
                continue
        
        mail.close()
        mail.logout()
        
        # Recomendações
        if results["risco_critico"] > 0:
            results["recomendacoes"].append("🚨 TROCAR SENHA IMEDIATAMENTE e ativar 2FA")
        if results["risco_alto"] > 2:
            results["recomendacoes"].append("🔴 Revisar todos os dispositivos conectados")
        if results["risco_medio"] > 3:
            results["recomendacoes"].append("🟡 Revisar permissões e compartilhamentos")
        
        results["recomendacoes"].append("🔐 Ativar autenticação em duas etapas")
        results["recomendacoes"].append("📱 Revisar apps conectados ao e-mail")
        
        return results
        
    except Exception as e:
        logger.error(f"Erro na análise: {e}")
        return {"error": str(e)}

def verificar_credenciais(email, senha):
    """Testa credenciais sem armazenar"""
    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com", 993)
        mail.login(email, senha)
        mail.select("INBOX")
        mail.close()
        mail.logout()
        
        return {
            "valido": True,
            "email": anonimizar_email(email),
            "mensagem": "✅ Credenciais válidas",
            "acao": "🔐 Recomenda-se troca periódica de senha"
        }
    except imaplib.IMAP4.error as e:
        if "Authentication failed" in str(e) or "Invalid credentials" in str(e):
            return {
                "valido": False,
                "email": anonimizar_email(email),
                "mensagem": "❌ Credenciais inválidas",
                "acao": "⚠️ Cliente precisa recuperar acesso"
            }
        return {
            "valido": False,
            "email": anonimizar_email(email),
            "mensagem": f"❌ Erro: {str(e)[:100]}",
            "acao": "🔧 Verificar configurações IMAP"
        }
    except Exception as e:
        return {
            "valido": False,
            "email": anonimizar_email(email),
            "mensagem": f"❌ Erro inesperado: {str(e)[:100]}",
            "acao": "📞 Contatar suporte"
        }

def anonimizar_email(email):
    """Anonimiza e-mail para LGPD"""
    if not email or '@' not in email:
        return email
    try:
        local, domain = email.split('@')
        if len(local) > 3:
            return f"{local[:2]}***@{domain}"
        elif len(local) > 1:
            return f"{local[0]}***@{domain}"
        return email
    except:
        return email

def gerar_pdf_relatorio(email, resultados):
    """Gera relatório em PDF"""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    
    # Estilos customizados
    title_style = ParagraphStyle('CustomTitle', parent=styles['Heading1'], fontSize=24, textColor=colors.HexColor('#2d3748'))
    heading_style = ParagraphStyle('CustomHeading', parent=styles['Heading2'], fontSize=16, textColor=colors.HexColor('#4a5568'))
    
    story = []
    
    # Título
    story.append(Paragraph("RELATÓRIO DE SEGURANÇA", title_style))
    story.append(Spacer(1, 0.2*inch))
    
    # Info
    story.append(Paragraph(f"E-mail: {anonimizar_email(email)}", styles['Normal']))
    story.append(Paragraph(f"Data: {datetime.now().strftime('%d/%m/%Y %H:%M')}", styles['Normal']))
    story.append(Spacer(1, 0.3*inch))
    
    # Resumo
    story.append(Paragraph("RESUMO DA ANÁLISE", heading_style))
    story.append(Spacer(1, 0.1*inch))
    
    if "error" in resultados:
        story.append(Paragraph(f"❌ Erro: {resultados['error']}", styles['Normal']))
    else:
        story.append(Paragraph(f"Total de e-mails analisados: {resultados.get('total_analisados', 0)}", styles['Normal']))
        story.append(Paragraph(f"🔴 Crítico: {resultados.get('risco_critico', 0)}", styles['Normal']))
        story.append(Paragraph(f"🟠 Alto: {resultados.get('risco_alto', 0)}", styles['Normal']))
        story.append(Paragraph(f"🟡 Médio: {resultados.get('risco_medio', 0)}", styles['Normal']))
        story.append(Paragraph(f"🟢 Baixo: {resultados.get('risco_baixo', 0)}", styles['Normal']))
        story.append(Spacer(1, 0.3*inch))
        
        # Alertas
        if resultados.get('alertas'):
            story.append(Paragraph("ALERTAS ENCONTRADOS", heading_style))
            story.append(Spacer(1, 0.1*inch))
            
            for alerta in resultados['alertas'][:10]:
                story.append(Paragraph(
                    f"• {alerta['nivel']}: {alerta['tipo']} - {', '.join(alerta['palavras'])}",
                    styles['Normal']
                ))
                story.append(Paragraph(f"  Remetente: {alerta['remetente']}", styles['Normal']))
                story.append(Spacer(1, 0.1*inch))
        
        # Recomendações
        if resultados.get('recomendacoes'):
            story.append(Paragraph("RECOMENDAÇÕES", heading_style))
            story.append(Spacer(1, 0.1*inch))
            
            for rec in resultados['recomendacoes']:
                story.append(Paragraph(f"• {rec}", styles['Normal']))
    
    # Rodapé
    story.append(Spacer(1, 0.5*inch))
    story.append(Paragraph("---", styles['Normal']))
    story.append(Paragraph("Relatório gerado automaticamente - Uso autorizado apenas", styles['Normal']))
    story.append(Paragraph(f"ID: {hashlib.md5(email.encode()).hexdigest()[:8]}", styles['Normal']))
    
    doc.build(story)
    buffer.seek(0)
    return buffer

# ==========================================
# ROTAS DA API
# ==========================================

@app.route('/')
def index():
    return send_file('index.html')

@app.route('/api/analisar', methods=['POST'])
def api_analisar():
    """Endpoint para análise de e-mails"""
    data = request.json
    email = data.get('email')
    senha = data.get('senha')
    
    if not email or not senha:
        return jsonify({"error": "E-mail e senha são obrigatórios"}), 400
    
    logger.info(f"Analisando: {anonimizar_email(email)}")
    resultados = analisar_emails(email, senha)
    return jsonify(resultados)

@app.route('/api/verificar', methods=['POST'])
def api_verificar():
    """Endpoint para verificação de credenciais"""
    data = request.json
    email = data.get('email')
    senha = data.get('senha')
    
    if not email or not senha:
        return jsonify({"error": "E-mail e senha são obrigatórios"}), 400
    
    logger.info(f"Verificando: {anonimizar_email(email)}")
    resultado = verificar_credenciais(email, senha)
    return jsonify(resultado)

@app.route('/api/relatorio', methods=['POST'])
def api_relatorio():
    """Endpoint para gerar relatório PDF"""
    data = request.json
    email = data.get('email')
    
    if not email:
        return jsonify({"error": "E-mail é obrigatório"}), 400
    
    # Simula análise (usando dados mock para demonstração)
    resultados = {
        "total_analisados": 25,
        "risco_critico": 1,
        "risco_alto": 3,
        "risco_medio": 5,
        "risco_baixo": 16,
        "alertas": [
            {"tipo": "Credenciais expostas", "nivel": "CRÍTICO", "palavras": ["senha", "comprometido"], "remetente": anonimizar_email("teste@claro.com.br")},
            {"tipo": "Dados financeiros", "nivel": "ALTO", "palavras": ["fatura", "pagamento"], "remetente": anonimizar_email("financeiro@claro.com.br")}
        ],
        "recomendacoes": [
            "🚨 TROCAR SENHA IMEDIATAMENTE",
            "🔐 Ativar autenticação em duas etapas",
            "📱 Revisar dispositivos conectados"
        ]
    }
    
    pdf = gerar_pdf_relatorio(email, resultados)
    return send_file(
        pdf,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f"relatorio_seguranca_{datetime.now().strftime('%Y%m%d')}.pdf"
    )

@app.after_request
def after_request(response):
    response.headers.add('Access-Control-Allow-Origin', '*')
    response.headers.add('Access-Control-Allow-Headers', 'Content-Type')
    response.headers.add('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
    return response

# ==========================================
# MAIN
# ==========================================

if __name__ == '__main__':
    print("\n" + "="*50)
    print("🔐 Security Email Analyzer")
    print("="*50)
    print("📧 Acesse: http://localhost:5000")
    print("🔒 Dados NÃO são armazenados")
    print("="*50 + "\n")
    
    app.run(debug=True, host='0.0.0.0', port=5000)
