import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # API Keys principais
    OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
    # Usada apenas pelo estudo do TFM (estudo_tfm.py); o resto do SOCHAI continua na OpenAI.
    ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
    ANTHROPIC_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5")
    # Só necessário se a chave não estiver associada a um workspace (erro 400 "not scoped to a workspace").
    ANTHROPIC_WORKSPACE_ID = os.getenv("ANTHROPIC_WORKSPACE_ID")
    TAVILY_API_KEY = os.getenv("TAVILY_API_KEY")
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
    
    # Gmail Configuration
    GMAIL_CREDENTIALS_FILE = os.getenv("GOOGLE_APPLICATION_CREDENTIALS")
    GMAIL_TOKEN_FILE = os.getenv("GMAIL_TOKEN")
    
    # SOCHAI Email Configuration
    SOC_EMAIL_RECIPIENT = os.getenv("SOC_EMAIL_RECIPIENT")
    SOC_EMAIL_SENDER = os.getenv("SOC_EMAIL_SENDER")
    
    # APIs opcionais para Threat Intelligence
    # ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
    # URLVOID_API_KEY = os.getenv("URLVOID_API_KEY")
    
    # Configuração do SOCHAI
    WEBHOOK_PORT = 8000
    DASHBOARD_PORT = 8501

    # Database (SQLite — path relativo ao projeto)
    DATABASE_URL = "sqlite:///soc_database.db"

    # HITL SLA defaults (minutos)
    HITL_SLA_CRITICAL = 15
    HITL_SLA_HIGH = 30
    HITL_SLA_NORMAL = 60

    # Captura automática de métricas a cada incidente ingerido. Dá uma série
    # temporal alinhada com o fluxo de incidentes (é o eixo do estudo de
    # eficácia), ao custo de uma linha em metric_snapshots por alerta — cada
    # payload ronda os 5 KB. Desligar com AUTO_SNAPSHOT_ON_INCIDENT=0 no .env.
    AUTO_SNAPSHOT_ON_INCIDENT = os.getenv("AUTO_SNAPSHOT_ON_INCIDENT", "1") not in ("0", "false", "False")

    # Validação de configuração — aviso sem bloquear arranque
    @classmethod
    def validate_required_config(cls):
        optional_llm = [
            ("OPENAI_API_KEY", cls.OPENAI_API_KEY),
            ("TAVILY_API_KEY", cls.TAVILY_API_KEY),
            ("VIRUSTOTAL_API_KEY", cls.VIRUSTOTAL_API_KEY),
        ]
        missing = [k for k, v in optional_llm if not v]
        if missing:
            print(f"[AVISO] Chaves em falta (pipeline LLM desativado): {', '.join(missing)}")
        return True

    @classmethod
    def llm_available(cls) -> bool:
        return bool(cls.OPENAI_API_KEY)

    @classmethod
    def gmail_available(cls) -> bool:
        return bool(cls.GMAIL_TOKEN_FILE and cls.GMAIL_CREDENTIALS_FILE)
    
config = Config()