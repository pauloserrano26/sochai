"""
estudo_tfm.py — Dados e lógica do estudo do TFM (SOC gamificado por IA).

Amostra de 30 participantes em dois grupos de 15:
  UC — utilizadores comuns de escritório (perfil não técnico)
  TI — estudantes de TI e cibersegurança (perfil técnico)

Cada participante tem um ativo, uma vulnerabilidade crítica e um tipo de
incidente (fichas Resultados_SOC_Gamificado_UC/TI) e responde a NUM_CENARIOS
cenários em sequência (rondas), cada um com TIMER_SEGUNDOS para responder. O módulo:

  * mantém essa tabela (PARTICIPANTES) — fonte única para seed, API e dashboard;
  * gera o cenário de quiz de cada participante em JSON estrito, com o contrato
    de formatação do TFM (SYSTEM_PROMPT) — via Claude (Anthropic) quando há chave, ou a partir
    de templates fixos quando não há (o estudo não pode depender da rede);
  * baralha as opções de forma determinística por participante, para que a letra
    correta não seja um padrão.

Todos os dados são sintéticos: IPs em blocos RFC1918 / TEST-NET, domínios .test.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from config import config

TIMER_SEGUNDOS = 90        # tempo máximo por cenário (protocolo do TFM)
NUM_CENARIOS = 5             # cenários (rondas) por participante
RONDA_TREINO = 0             # ronda de familiarização: antes da 1, fora da análise e sem XP/HRS
TOLERANCIA_SEGUNDOS = 1.5    # folga para latência de rede na submissão
LETRAS = ("A", "B", "C", "D")
CHAVES_CENARIO = (
    "cenario", "alerta_soc", "pergunta", "opcoes",
    "opcao_correta", "justificacao_resposta", "pontuacao_base",
)

# Contrato de formatação do motor de IA (secção 3 do TFM).
SYSTEM_PROMPT = """Tu és o motor de IA de um protótipo de SOC Gamificado. O teu objetivo é gerar
cenários de incidentes de cibersegurança e desafios em formato de quiz, adaptados
dinamicamente ao PERFIL_UTILIZADOR (UC ou TI), ATIVO_AFETADO e VULNERABILIDADE.

Regras de calibração:
- Se UC: Usa linguagem simples, empresarial, focada em engenharia social e ações
físicas (ex: desligar cabos).
- Se TI: Usa linguagem técnica avançada, termos técnicos (ex: logs, portas,
exploits) e ações lógicas de mitigação.

Regras adicionais:
- Português de Portugal. Dados 100% sintéticos (IPs 192.0.2.x / 198.51.100.x /
203.0.113.x / 192.168.x.x e domínios .test), nunca dados reais.
- As 4 opções devem ter comprimento e nível de detalhe semelhantes; a opção correta
não pode ser sistematicamente a mais longa.
- Os distratores têm de ser plausíveis (erros reais de quem reage mal), nunca absurdos.

Gera 1 pergunta de escolha múltipla com 4 opções (apenas uma correta). Responde
OBRIGATORIAMENTE em JSON estrito com as chaves: cenario, alerta_soc, pergunta,
opcoes (A, B, C, D), opcao_correta, justificacao_resposta, pontuacao_base."""


# Nomes de utilizador dos participantes: NUNCA no código (o repositório é público e a
# ligação código → pessoa desfaria a pseudonimização do estudo). Ficam no ficheiro local
# participantes_tfm.local.json ({"UC-01": "utilizador", ...}), excluído pelo .gitignore.
# Sem esse ficheiro, cada participante usa o próprio código como nome de utilizador (ex.: uc-01).
FICHEIRO_HANDLES = Path(__file__).with_name("participantes_tfm.local.json")


def _carregar_handles() -> Dict[str, str]:
    if not FICHEIRO_HANDLES.exists():
        return {}
    # Um ficheiro inválido deve falhar de forma visível: cair para os códigos em silêncio
    # desligaria os participantes das contas que já usam.
    return json.loads(FICHEIRO_HANDLES.read_text(encoding="utf-8"))


_HANDLES = _carregar_handles()


def _p(pid, grupo, perfil, ativo, asset_type, vuln, incidente, crit, ip):
    return {
        "id": pid, "handle": _HANDLES.get(pid, pid.lower()), "grupo": grupo, "perfil": perfil,
        "ativo": ativo, "asset_type": asset_type, "vulnerabilidade": vuln,
        "incidente": incidente, "criticidade": crit, "ip": ip,
        "cenario_id": f"CEN-{pid.split('-')[1]}",
    }


# ── Grupo A — Utilizadores Comuns (Resultados_SOC_Gamificado_UC.pdf) ─────────
_UC = [
    _p("UC-01", "UC", "Assistente Administrativo", "PC Windows 11 + Outlook",
       "workstation", "Ausência de MFA na conta Cloud", "Ataque de Credential Stuffing", "MEDIO", "192.168.10.11"),
    _p("UC-02", "UC", "Técnico de Recursos Humanos", "PC Windows 11 + Software RH",
       "workstation", "Navegador web desatualizado", "Drive-by Download (Malware)", "ALTO", "192.168.10.12"),
    _p("UC-03", "UC", "Gestor Financeiro", "Laptop Corporativo + Excel",
       "workstation", "Reutilização de password", "Phishing direcionado (Spear-Phishing)", "ALTO", "192.168.10.13"),
    _p("UC-04", "UC", "Recepcionista / Front Desk", "PC Desktop + Sistema Interno",
       "workstation", "Portas USB desbloqueadas", "Drop Attack (Pen drive)", "BAIXO", "192.168.10.14"),
    _p("UC-05", "UC", "Consultor de Vendas", "Smartphone Android Empresa",
       "workstation", "Instalação de apps externas", "Spyware / Exfiltração", "MEDIO", "192.168.10.15"),
    _p("UC-06", "UC", "Contabilista", "PC Windows 10",
       "workstation", "Partilha sem encriptação", "Fuga de dados acidental", "ALTO", "192.168.10.16"),
    _p("UC-07", "UC", "Gestor de Marketing", "Conta Redes Sociais + Laptop",
       "workstation", "Tokens de sessão persistentes", "Session Hijacking", "MEDIO", "192.168.10.17"),
    _p("UC-08", "UC", "Assistente Jurídico", "Laptop Empresa",
       "workstation", "Falta de verificação remetentes", "Phishing de fatura falsa", "ALTO", "192.168.10.18"),
    _p("UC-09", "UC", "Diretor de Operações", "iPad Empresa",
       "workstation", "Ligação a Wi-Fi públicas", "Man-in-the-Middle (MitM)", "ALTO", "192.168.10.19"),
    _p("UC-10", "UC", "Apoio ao Cliente", "PC Desktop + CRM",
       "workstation", "Acesso sem privilégio mínimo", "Abuso por eng. social", "MEDIO", "192.168.10.20"),
    _p("UC-11", "UC", "Apoio ao Cliente", "PC Desktop + CRM",
       "workstation", "Acesso sem privilégio mínimo", "Abuso por eng. social", "MEDIO", "192.168.10.21"),
    _p("UC-12", "UC", "Assistente Administrativo", "PC Windows 11 + Outlook",
       "workstation", "Ausência de MFA na conta Cloud", "Abuso por eng. social", "MEDIO", "192.168.10.22"),
    _p("UC-13", "UC", "Gestor de Marketing", "Conta Redes Sociais + Laptop",
       "workstation", "Tokens de sessão persistentes", "Session Hijacking", "MEDIO", "192.168.10.23"),
    _p("UC-14", "UC", "Consultor de Vendas", "Smartphone Android Empresa",
       "workstation", "Instalação de apps externas", "Spyware / Exfiltração", "MEDIO", "192.168.10.24"),
    _p("UC-15", "UC", "Técnico de Recursos Humanos", "PC Windows 11 + Software RH",
       "workstation", "Navegador web desatualizado", "Drive-by Download (Malware)", "ALTO", "192.168.10.25"),
]

# ── Grupo B — Estudantes de TI (Resultados_SOC_Gamificado_TI.pdf) ────────────
_TI = [
    _p("TI-01", "TI", "Redes e Sistemas", "Servidor Linux (Ubuntu Server)",
       "server", "Chave SSH fraca", "Força bruta e intrusão", "ALTO", "192.168.20.11"),
    _p("TI-02", "TI", "Desenvolvimento Web", "Servidor Apache + BD",
       "server", "Input não sanitizado", "Injeção de SQL (SQLi)", "ALTO", "192.168.20.12"),
    _p("TI-03", "TI", "Cibersegurança", "Máquina Virtual de Testes",
       "workstation", "Serviços antigos ativos (Telnet)", "Rastreio e exploração", "MEDIO", "192.168.20.13"),
    _p("TI-04", "TI", "Engenharia de Software", "Repositório Git",
       "server", "API Keys expostas em código", "Exfiltração de credenciais", "ALTO", "192.168.20.14"),
    _p("TI-05", "TI", "Administração de Redes", "Router/Switch Virtualizado",
       "router", "Password por defeito painel admin", "Alteração de rotas", "CRITICO", "192.168.20.15"),
    _p("TI-06", "TI", "Cloud Computing", "Instância AWS / Azure",
       "server", "Armazenamento público (S3)", "Exposição de backups SOC", "CRITICO", "192.168.20.16"),
    _p("TI-07", "TI", "Inteligência Artificial", "Ambiente Python (Docker)",
       "server", "Bibliotecas open-source antigas", "Execução Remota de Código", "ALTO", "192.168.20.17"),
    _p("TI-08", "TI", "Cibersegurança", "Firewall Virtual",
       "firewall", "Regras de input permissivas", "Movimento Lateral na rede", "CRITICO", "192.168.20.18"),
    _p("TI-09", "TI", "Sistemas Operativos", "Workstation Linux",
       "workstation", "Kernel antigo sem patch", "Escalada de Privilégios", "MEDIO", "192.168.20.19"),
    _p("TI-10", "TI", "Engenharia de Software", "Aplicação Web Node.js",
       "server", "Vulnerabilidade de Log4j", "Negação de Serviço (DDoS)", "ALTO", "192.168.20.20"),
    _p("TI-11", "TI", "Desenvolvimento Web", "Servidor Apache + BD",
       "server", "Input não sanitizado", "Injeção de SQL (SQLi)", "ALTO", "192.168.20.21"),
    _p("TI-12", "TI", "Administração de Redes", "Router/Switch Virtualizado",
       "router", "Password por defeito painel admin", "Alteração de rotas", "CRITICO", "192.168.20.22"),
    _p("TI-13", "TI", "Inteligência Artificial", "Ambiente Python (Docker)",
       "server", "Bibliotecas open-source antigas", "Execução Remota de Código", "ALTO", "192.168.20.23"),
    _p("TI-14", "TI", "Engenharia de Software", "Repositório Git",
       "server", "API Keys expostas em código", "Exfiltração de credenciais", "ALTO", "192.168.20.24"),
    _p("TI-15", "TI", "Inteligência Artificial", "Ambiente Python (Docker)",
       "server", "Bibliotecas open-source antigas", "Execução Remota de Código", "ALTO", "192.168.20.25"),
]

PARTICIPANTES: List[Dict] = _UC + _TI

# Contas extra para testes do orientador: jogam como qualquer participante, mas ficam
# fora de PARTICIPANTES, logo fora dos resultados, do CSV e das estatísticas UC vs TI.
_EXTRAS = [
    {**_p("TI-99", "TI", "Orientador (testes)", "Máquina Virtual de Testes",
          "workstation", "Serviços antigos ativos (Telnet)", "Rastreio e exploração", "MEDIO", "192.168.20.99"),
     "extra": True},
]
TODOS: List[Dict] = PARTICIPANTES + _EXTRAS
POR_ID: Dict[str, Dict] = {p["id"]: p for p in TODOS}


def cenario_id_de(p: Dict, ronda: int = 1) -> str:
    """ID do cenário de uma ronda. A ronda 1 mantém o ID original (CEN-01);
    a ronda de prática é CEN-01-0."""
    return p["cenario_id"] if ronda == 1 else f"{p['cenario_id']}-{ronda}"


# Ângulo de cada ronda: a mesma vulnerabilidade, mas um incidente distinto de cada vez.
FOCOS_RONDA = {
    1: "Deteção e primeira reação ao incidente (o que fazer logo ao ver o alerta).",
    2: "Variante diferente do incidente, com outro vetor ou sintoma, em que a decisão é "
       "sobre contenção/isolamento para travar a propagação.",
    3: "O incidente já está confirmado: a decisão é sobre investigação, preservação de "
       "evidências, escalonamento e comunicação (a quem avisar e o que não mexer).",
    4: "Fase de recuperação: a decisão é sobre erradicar a causa-raiz (a vulnerabilidade) "
       "e repor o serviço de forma segura, sem reabrir a porta ao atacante.",
    5: "Pós-incidente e prevenção: a decisão é sobre a medida de longo prazo mais eficaz "
       "(controlos, formação, monitorização) para que o incidente não se repita.",
}


class CenarioIndisponivel(RuntimeError):
    """Não foi possível gerar o cenário (só há template para a ronda 1)."""


def participante(pid: str) -> Optional[Dict]:
    return POR_ID.get((pid or "").upper())


# ── Templates (fallback sem LLM) ─────────────────────────────────────────────
# (cenario, alerta_soc, pergunta, opção correta, [3 distratores], justificação)
_TEMPLATES: Dict[str, Tuple[str, str, str, str, List[str], str]] = {
    # ── UC ──────────────────────────────────────────────────────────────────
    "UC-01": (
        "A conta Microsoft 365 do Assistente Administrativo dá acesso ao Outlook e aos ficheiros "
        "partilhados da empresa. A conta só pede a password: não existe um segundo passo de confirmação.",
        "ALERTA SOC [ALTA]: 38 tentativas de início de sessão falhadas em 2 minutos, vindas de países "
        "diferentes, seguidas de 1 início de sessão bem-sucedido às 03:12 que não foi feito pelo utilizador.",
        "O que deve fazer de imediato ao ver este alerta?",
        "Mudar a password, ativar a verificação em dois passos (MFA) e avisar logo o SOC",
        ["Não fazer nada, porque o último início de sessão foi bem-sucedido e portanto correu tudo bem",
         "Esperar até ao fim do dia de trabalho para ver se volta a acontecer algo estranho na conta",
         "Pedir a um colega que tente iniciar sessão na conta para confirmar se o problema é real"],
        "No credential stuffing o atacante testa passwords roubadas de outros sites. Sem MFA, uma "
        "password correta basta para entrar. Mudar a password e ativar MFA corta o acesso e avisar o "
        "SOC permite ver o que foi consultado.",
    ),
    "UC-02": (
        "O Técnico de RH abriu um artigo num site de notícias conhecido. O navegador está há meses sem "
        "ser atualizado e o site tinha um anúncio comprometido.",
        "ALERTA SOC [ALTA]: o antivírus bloqueou um ficheiro executável descarregado sozinho, sem qualquer "
        "clique, a partir de um anúncio. O navegador está 5 versões desatualizado.",
        "Qual é a melhor ação neste momento?",
        "Desligar o computador da rede, não abrir o ficheiro e contactar o SOC/TI para análise e atualização",
        ["Abrir o ficheiro descarregado para perceber o que é e se tem alguma informação importante",
         "Fechar apenas o separador do navegador e continuar a trabalhar normalmente no mesmo computador",
         "Reiniciar o computador e esperar que o problema desapareça sozinho depois do arranque"],
        "Num drive-by download basta visitar a página: o malware explora falhas conhecidas do navegador. "
        "Isolar o computador evita a propagação (há dados de RH) e a atualização fecha a falha.",
    ),
    "UC-03": (
        "O Gestor Financeiro usa a mesma password no email da empresa e em vários sites pessoais. "
        "Um desses sites sofreu recentemente uma fuga de dados.",
        "ALERTA SOC [ALTA]: email dirigido ao Gestor Financeiro, com o seu nome e cargo, a citar uma compra "
        "real recente e a pedir 'confirmação urgente' num link. A sua password consta de uma lista divulgada.",
        "O que deve fazer?",
        "Não clicar no link, reportar o email ao SOC e mudar a password (diferente para cada serviço)",
        ["Clicar no link, porque o email conhece detalhes reais e por isso deve ser um pedido legítimo",
         "Responder ao remetente a perguntar se o email é verdadeiro antes de tomar qualquer decisão",
         "Apagar o email e não dizer nada a ninguém, para não alarmar os restantes colegas do Financeiro"],
        "O spear-phishing usa dados reais para parecer credível, e a reutilização de password dá acesso "
        "mesmo sem enganar ninguém. Reportar protege os outros; uma password por serviço limita o dano.",
    ),
    "UC-04": (
        "A Recepcionista encontrou uma pen drive junto à entrada, com a etiqueta 'Salários 2026'. "
        "O computador da receção tem as portas USB desbloqueadas.",
        "ALERTA SOC [MÉDIA]: dispositivo USB desconhecido ligado ao PC da receção; o antivírus detetou um "
        "programa a tentar executar-se automaticamente a partir da pen.",
        "O que deve fazer agora?",
        "Retirar a pen, desligar o PC da rede e entregá-la ao SOC/TI sem a voltar a ligar",
        ["Abrir a pasta 'Salários 2026' para tentar descobrir de quem é a pen drive e devolvê-la",
         "Deixar a pen ligada e continuar a trabalhar, porque o antivírus já tratou do programa",
         "Ligar a pen a outro computador da empresa para verificar se o problema acontece igual"],
        "Pen drives deixadas de propósito (USB drop) têm malware que corre ao ligar. Isolar o PC e "
        "entregar a pen para análise evita a infeção da rede; a curiosidade é a isca.",
    ),
    "UC-05": (
        "O Consultor de Vendas instalou, fora da loja oficial, uma app 'gratuita' de leitura de cartões de "
        "visita no telemóvel da empresa.",
        "ALERTA SOC [ALTA]: a app pede acesso a contactos, microfone e SMS e envia dados para um servidor "
        "desconhecido de minuto a minuto.",
        "Qual é a reação correta?",
        "Desinstalar a app, desligar a rede do telemóvel e avisar o SOC para avaliar o que foi enviado",
        ["Manter a app instalada mas retirar-lhe apenas a permissão de acesso ao microfone do telemóvel",
         "Esperar que a app termine o que está a fazer antes de a fechar, para não perder os contactos",
         "Reiniciar o telemóvel, porque isso remove automaticamente as aplicações consideradas suspeitas"],
        "Apps de fora da loja oficial podem ser spyware. É preciso cortar o envio de dados e desinstalar; "
        "o SOC avalia a fuga (contactos de clientes) e quais credenciais devem ser mudadas.",
    ),
    "UC-06": (
        "A Contabilista enviou por email, sem proteção, uma folha de cálculo com NIF e IBAN de clientes "
        "para o contabilista externo, mas escreveu mal o endereço e o email seguiu para outra pessoa.",
        "ALERTA SOC [ALTA]: o sistema DLP detetou um anexo com 214 NIF/IBAN enviado sem encriptação para um "
        "domínio externo não autorizado.",
        "O que deve fazer?",
        "Comunicar de imediato ao SOC/responsável pela proteção de dados, para tentar recolher a mensagem",
        ["Enviar outro email ao destinatário errado a pedir que apague a mensagem, e não dizer a ninguém",
         "Esperar uns dias para ver se o destinatário responde antes de envolver outras pessoas no assunto",
         "Apagar o email da pasta de enviados para que ninguém da empresa consiga ver o erro cometido"],
        "É uma fuga acidental de dados pessoais: o RGPD obriga a avaliar e, se necessário, notificar a "
        "CNPD em 72 horas, o que só é possível se for reportada logo. Esconder o erro agrava o risco.",
    ),
    "UC-07": (
        "O Gestor de Marketing deixou a sessão das redes sociais da empresa aberta ('manter sessão iniciada') "
        "no portátil, que usou numa rede de um café.",
        "ALERTA SOC [ALTA]: a conta de redes sociais da empresa publicou conteúdos a partir de um dispositivo e "
        "de uma localização nunca vistos, sem novo início de sessão.",
        "O que deve fazer primeiro?",
        "Terminar todas as sessões ativas, mudar a password, ativar MFA e avisar o SOC",
        ["Apagar as publicações estranhas e não mexer em mais nada, porque o problema fica resolvido",
         "Mudar apenas o nome de utilizador da conta para que o atacante deixe de a encontrar",
         "Terminar a sessão apenas no portátil, porque isso encerra também a sessão do atacante"],
        "O atacante copiou o token de sessão, por isso não precisa da password. Só revogar todas as "
        "sessões o expulsa; apagar publicações não resolve a causa.",
    ),
    "UC-08": (
        "O Assistente Jurídico recebeu um email do 'CEO' a pedir o pagamento urgente de uma fatura em anexo. "
        "O endereço parece o do CEO, mas tem uma letra trocada.",
        "ALERTA SOC [ALTA]: email com domínio parecido com o da empresa (1 carácter diferente), SPF/DKIM em "
        "falha, com fatura anexa e um IBAN novo.",
        "O que deve fazer?",
        "Não pagar nem abrir o anexo, confirmar com o CEO por telefone e reportar o email ao SOC",
        ["Pagar a fatura, porque o pedido vem do CEO e é urgente, e confirmar o pagamento mais tarde",
         "Responder ao próprio email a pedir ao remetente que confirme se o pedido é mesmo verdadeiro",
         "Abrir o anexo para conferir o valor da fatura antes de decidir se o pagamento deve avançar"],
        "A fraude do CEO explora urgência e autoridade. Responder ao mesmo email fala com o atacante; "
        "a confirmação tem de ser por um canal independente e conhecido.",
    ),
    "UC-09": (
        "O Diretor de Operações está num aeroporto e o iPad ligou-se automaticamente a uma rede Wi-Fi aberta "
        "chamada 'Aeroporto_Free_WiFi'.",
        "ALERTA SOC [ALTA]: aviso de certificado inválido ao abrir o email corporativo no iPad, ligado a um Wi-Fi "
        "público; possível interceção do tráfego.",
        "Qual é a melhor reação?",
        "Desligar o Wi-Fi, usar dados móveis ou a VPN da empresa e avisar o SOC",
        ["Aceitar o aviso do certificado e continuar, porque é apenas um aviso comum de rede pública",
         "Continuar ligado ao Wi-Fi mas evitar abrir anexos de email enquanto estiver no aeroporto",
         "Mudar o nome do iPad nas definições para que quem está na rede não o consiga encontrar"],
        "Num ataque Man-in-the-Middle o tráfego passa pelo atacante. O aviso de certificado é precisamente o "
        "sinal; sair da rede e usar um canal cifrado protege a sessão.",
    ),
    "UC-10": (
        "O Apoio ao Cliente tem acesso a todos os dados do CRM, incluindo dados financeiros de que não precisa. "
        "Alguém liga a dizer ser 'da Direção' e pede o histórico completo de um cliente.",
        "ALERTA SOC [MÉDIA]: pedido de exportação de dados financeiros completos de um cliente feito por "
        "telefone; a origem do pedido não foi verificada.",
        "O que deve fazer?",
        "Recusar a exportação, validar a identidade por um canal oficial e reportar a tentativa ao SOC",
        ["Enviar os dados pedidos, porque quem liga diz pertencer à Direção e o assunto parece urgente",
         "Enviar apenas metade dos dados, para reduzir o risco caso o pedido não seja legítimo",
         "Pedir ao interlocutor o seu número de colaborador e enviar se o número parecer correto"],
        "Quem faz engenharia social aproveita a autoridade e a pressa. A identidade valida-se por canal "
        "conhecido; com privilégio mínimo este acesso nem estaria disponível.",
    ),
    # ── TI ──────────────────────────────────────────────────────────────────
    "TI-01": (
        "O Ubuntu Server 192.168.20.11 expõe o SSH (22/tcp) com PasswordAuthentication yes e uma chave "
        "privada sem passphrase partilhada em vários postos.",
        "ALERTA SOC [CRÍTICA]: /var/log/auth.log com 1 240 'Failed password for root' de 203.0.113.45 em 6 min, "
        "seguidos de 'Accepted publickey for deploy' do mesmo IP.",
        "Qual é a resposta de contenção e correção mais adequada?",
        "Bloquear o IP, revogar e rodar a chave, desativar PasswordAuthentication e ativar fail2ban",
        ["Mudar apenas a porta do SSH de 22 para 2222, deixando a configuração e as chaves como estão",
         "Reiniciar o sshd para terminar a sessão ativa e manter a mesma configuração de autenticação",
         "Apagar o auth.log para reduzir o ruído e continuar a monitorizar apenas as novas tentativas"],
        "O 'Accepted publickey' após força bruta indica chave comprometida: é preciso revogar/rodar a "
        "chave e fechar a autenticação por password. Mudar a porta é obscuridade, não correção.",
    ),
    "TI-02": (
        "O Apache 192.168.20.12 serve um formulário PHP que concatena $_GET['id'] diretamente numa query "
        "à base de dados MariaDB, sem validação.",
        "ALERTA SOC [CRÍTICA]: access.log: GET /produto.php?id=1' UNION SELECT user,password FROM users-- "
        "com resposta 200 de 4 KB anómalos e pico de consultas a information_schema.",
        "Qual é a correção de raiz mais adequada?",
        "Usar prepared statements com validação de input e conta de BD com privilégios mínimos",
        ["Filtrar apenas as aspas simples (') do input, deixando o resto da query concatenado como está",
         "Desativar as mensagens de erro do PHP para esconder detalhes da base de dados do atacante",
         "Limitar o tamanho máximo do campo do formulário para impedir payloads longos de injeção"],
        "A injeção de SQL resolve-se separando código de dados (queries parametrizadas). Filtros por "
        "caracteres e esconder erros são contornáveis e não removem a vulnerabilidade.",
    ),
    "TI-03": (
        "A VM de testes 192.168.20.13 tem o Telnet (23/tcp) e o FTP (21/tcp) ativos e acessíveis a partir "
        "da rede dos estudantes.",
        "ALERTA SOC [ALTA]: IDS: varrimento SYN de 198.51.100.77 às portas 1–1024, seguido de sessão Telnet "
        "com tentativas admin/admin e credenciais em texto claro.",
        "Qual é a ação mais adequada?",
        "Desativar Telnet/FTP (usar SSH/SFTP), restringir por firewall e rever logs de acessos",
        ["Manter o Telnet ativo mas mudar a password por defeito do utilizador admin para outra mais forte",
         "Bloquear apenas o ICMP (ping) na firewall, para impedir que o rastreio descubra a máquina",
         "Ignorar o alerta, porque se trata apenas de uma VM de testes sem dados de produção"],
        "Telnet e FTP enviam credenciais em claro e não têm justificação em 2026. A solução é eliminar os "
        "serviços e verificar se houve acesso; a VM de testes pode servir de pivô.",
    ),
    "TI-04": (
        "O repositório Git público contém um .env com uma chave de API de cloud num commit antigo, ainda "
        "presente no histórico.",
        "ALERTA SOC [CRÍTICA]: secret scanning: chave detetada no commit a1b2c3d; o CloudTrail mostra "
        "ListBuckets/GetObject com essa chave a partir de 192.0.2.99.",
        "Qual é a resposta correta?",
        "Revogar e rodar a chave, rever os logs de uso e limpar o histórico (git filter-repo/BFG)",
        ["Apagar o ficheiro .env num novo commit, porque deixa de aparecer na versão atual do repositório",
         "Tornar o repositório privado e manter a mesma chave, já que deixa de estar visível publicamente",
         "Reescrever apenas o último commit com git commit --amend e fazer push com a opção --force"],
        "Uma chave exposta tem de ser considerada comprometida: revogar é o primeiro passo. Apagar no "
        "último commit ou tornar privado não remove nem invalida o que já foi copiado.",
    ),
    "TI-05": (
        "O router/switch virtual 192.168.20.15 mantém as credenciais de fábrica admin/admin na interface de "
        "gestão, acessível a partir da rede de utilizadores.",
        "ALERTA SOC [CRÍTICA]: syslog: login admin de 192.168.20.99 às 02:41 e alteração de rotas: "
        "0.0.0.0/0 via 192.0.2.66 (next-hop desconhecido); configuração guardada.",
        "Qual é a resposta mais adequada?",
        "Repor a configuração conhecida, mudar credenciais e limitar a gestão por ACL a uma rede dedicada",
        ["Remover apenas a rota maliciosa e manter as credenciais atuais até à próxima janela de manutenção",
         "Desligar a interface de gestão durante a noite e voltar a ativá-la de manhã com as mesmas contas",
         "Mudar a password do utilizador admin mas deixar a gestão acessível a partir de toda a rede"],
        "A rota 0.0.0.0/0 para um next-hop desconhecido desvia todo o tráfego. É preciso repor a "
        "configuração, trocar credenciais e restringir quem pode gerir o equipamento.",
    ),
    "TI-06": (
        "O bucket S3 'backups-prod' tem ACL public-read e o Block Public Access desativado, e guarda cópias "
        "de segurança com dados pessoais.",
        "ALERTA SOC [CRÍTICA]: CloudTrail/GuardDuty: pedidos GetObject anónimos ao bucket a partir de "
        "203.0.113.12; 3,4 GB transferidos em 10 minutos.",
        "Qual é a resposta mais adequada?",
        "Ativar Block Public Access, remover ACL/policies públicas e tratar os dados como comprometidos",
        ["Apagar os objetos mais recentes do bucket para reduzir a quantidade de dados que ficam expostos",
         "Mudar o nome do bucket, para que o atacante deixe de conseguir encontrar o endereço original",
         "Ativar o versioning do bucket para conseguir recuperar versões anteriores dos ficheiros expostos"],
        "O acesso anónimo é a causa: fechá-lo é o primeiro passo. Os dados já descarregados têm de ser "
        "tratados como fuga (RGPD) e as credenciais neles contidas rodadas.",
    ),
    "TI-07": (
        "O contentor Docker com Jupyter (8888/tcp exposto) usa um pacote Python antigo com CVE de "
        "desserialização insegura, que permite execução remota de código.",
        "ALERTA SOC [CRÍTICA]: Falco: processo filho /bin/sh iniciado por jupyter-notebook e ligação de saída "
        "para 198.51.100.120:4444 (possível reverse shell).",
        "Qual é a resposta mais adequada?",
        "Isolar o contentor, preservar evidências, reconstruir a imagem atualizada e proteger o Jupyter",
        ["Reiniciar o contentor, porque ao reiniciar o shell remoto é terminado e a ameaça desaparece",
         "Instalar um antivírus dentro do contentor e mantê-lo a correr com a mesma imagem de base",
         "Bloquear apenas a porta de saída 4444 na firewall e manter a imagem e as dependências atuais"],
        "Um RCE ativo exige contenção e preservação de evidências antes de reconstruir. Reiniciar ou "
        "bloquear uma porta não remove a vulnerabilidade, que será explorada de novo.",
    ),
    "TI-08": (
        "A firewall virtual tem uma regra de input 'allow any any' entre a DMZ e a rede interna, "
        "colocada acima das restantes regras.",
        "ALERTA SOC [ALTA]: NetFlow: o host da DMZ 192.168.20.50 varre 445/3389 na LAN, seguido de "
        "autenticações SMB em vários servidores (possível pass-the-hash).",
        "Qual é a resposta mais adequada?",
        "Isolar o host da DMZ e substituir o 'any any' por regras de menor privilégio (default deny)",
        ["Acrescentar uma regra de bloqueio no fim da lista de regras para travar o tráfego do host",
         "Desativar o registo (log) da regra permissiva para libertar capacidade de processamento",
         "Aumentar os recursos da firewall virtual para que consiga processar o tráfego adicional"],
        "Uma regra de bloqueio abaixo de um 'any any' nunca é avaliada. O movimento lateral só se corta "
        "isolando o host e voltando a uma política default deny com segmentação.",
    ),
    "TI-09": (
        "A workstation Linux corre um kernel 4.4 sem patches de segurança desde 2022 (exposto a falhas "
        "de escalada como a CVE-2016-5195, Dirty COW).",
        "ALERTA SOC [ALTA]: auditd: processo com uid=1001 a obter euid=0 após escrita em /proc/self/mem e "
        "nova conta com uid 0 adicionada ao /etc/passwd.",
        "Qual é a resposta mais adequada?",
        "Isolar a máquina, preservar logs/memória, remover backdoors e atualizar o kernel com reboot",
        ["Remover apenas a nova conta do /etc/passwd e deixar a workstation a funcionar com o kernel atual",
         "Atualizar o kernel sem reiniciar, porque o novo kernel só é aplicado ao fim de alguns dias",
         "Mudar apenas a password do root e manter a máquina ligada à rede enquanto a investigação decorre"],
        "Com root obtido, a máquina é de confiança zero: isolar, preservar evidências e remover "
        "persistência. O patch do kernel só tem efeito após reiniciar.",
    ),
    "TI-10": (
        "A aplicação Node.js delega o registo de eventos num microserviço Java com Log4j 2.15.0, vulnerável "
        "a CVE-2021-45105 (recursão não controlada em lookups).",
        "ALERTA SOC [ALTA]: pedidos com '${ctx:loop}' no User-Agent; CPU do microserviço a 100 %, "
        "StackOverflowError nos logs, latência > 30 s e 5 000 req/s vindos de 12 IPs.",
        "Qual é a resposta mais adequada?",
        "Atualizar o Log4j (≥ 2.17.1), aplicar rate limiting/WAF e desativar lookups nas mensagens",
        ["Reiniciar o microserviço de minuto a minuto e manter a versão atual do Log4j em produção",
         "Bloquear todo o tráfego externo da aplicação até que o ataque pare de forma espontânea",
         "Remover o campo User-Agent dos pedidos no Node.js e manter o microserviço sem alterações"],
        "A causa é a biblioteca vulnerável: atualizar e desativar lookups elimina o vetor. Rate limiting "
        "e WAF contêm o volume enquanto o patch é aplicado.",
    ),
}


# ── Cenário de prática (ronda 0) ─────────────────────────────────────────────
# Item de familiarização com a interface e o cronómetro, excluído da análise.
# Igual para todos os participantes do mesmo grupo (só a linguagem segue o perfil),
# sempre por template (nunca LLM) e com um tema que não coincide com nenhum dos
# incidentes do estudo, para não servir de pista para os cenários que contam.
_TREINO: Dict[str, Tuple[str, str, str, str, List[str], str]] = {
    "UC": (
        "Vais sair para almoçar e o teu computador fica ligado na secretária, num espaço aberto "
        "por onde passam colegas e visitantes.",
        "ALERTA SOC [BAIXA]: o posto de trabalho está desbloqueado e sem atividade há 10 minutos, "
        "com o email e uma pasta partilhada abertos.",
        "Qual é o hábito correto antes de te afastares do computador?",
        "Bloquear o ecrã (Windows + L) sempre que te afastas, mesmo que seja por pouco tempo",
        ["Baixar o brilho do ecrã para que quem passa não consiga ler o que está aberto",
         "Deixar o computador como está, porque no escritório só circulam pessoas de confiança",
         "Desligar apenas o monitor e manter a sessão aberta para retomar o trabalho mais depressa"],
        "Um posto desbloqueado deixa qualquer pessoa usar a tua conta, ler o email ou copiar "
        "ficheiros em teu nome. Bloquear o ecrã demora um segundo e protege a sessão. "
        "(Cenário de prática: não conta para o estudo.)",
    ),
    "TI": (
        "O servidor interno intranet.test (192.168.20.5) serve a intranet por HTTPS com um "
        "certificado TLS da CA interna, renovado à mão uma vez por ano.",
        "ALERTA SOC [BAIXA]: monitorização: o certificado TLS de intranet.test expira dentro de 5 dias "
        "(notAfter 2026-11-30) e não existe renovação automática configurada.",
        "Qual é a ação mais adequada?",
        "Renovar já o certificado, validar a cadeia instalada e automatizar a renovação com alerta prévio",
        ["Deixar expirar e pedir aos utilizadores que aceitem a exceção de certificado no navegador",
         "Desativar o HTTPS na intranet e servir em HTTP até haver tempo para tratar do certificado",
         "Gerar um certificado autoassinado com validade de 10 anos para não voltar a ter o problema"],
        "Um certificado expirado quebra o serviço e habitua os utilizadores a ignorar avisos de "
        "segurança, o que facilita ataques Man-in-the-Middle. Renovar a tempo e automatizar evita "
        "a repetição. (Cenário de prática: não conta para o estudo.)",
    ),
}


def cenario_treino(p: Dict) -> Dict:
    cen, alerta, perg, correta, distr, just = _TREINO[p["grupo"]]
    opcoes, letra = _embaralhar(p["id"], correta, [correta, *distr], RONDA_TREINO)
    return {
        "cenario": cen, "alerta_soc": alerta, "pergunta": perg,
        "opcoes": opcoes, "opcao_correta": letra,
        "justificacao_resposta": just, "pontuacao_base": 0,
    }


# Participantes com o mesmo ativo/vulnerabilidade de outro reutilizam o seu template.
_TEMPLATE_DE = {
    "UC-11": "UC-10", "UC-12": "UC-01", "UC-13": "UC-07", "UC-14": "UC-05", "UC-15": "UC-02",
    "TI-11": "TI-02", "TI-12": "TI-05", "TI-13": "TI-07", "TI-14": "TI-04", "TI-15": "TI-07",
    "TI-99": "TI-03",
}


# ── Construção e validação do cenário ────────────────────────────────────────

def _embaralhar(pid: str, correta: str, opcoes: List[str], ronda: int = 1) -> Tuple[Dict[str, str], str]:
    """Baralha as 4 opções de forma determinística por participante e ronda.
    Devolve ({A..D: texto}, letra_correta)."""
    rng = random.Random(f"tfm-{pid}" if ronda == 1 else f"tfm-{pid}-{ronda}")
    ordem = list(opcoes)
    rng.shuffle(ordem)
    mapa = {LETRAS[i]: texto for i, texto in enumerate(ordem)}
    letra = next(l for l, t in mapa.items() if t == correta)
    return mapa, letra


def cenario_template(p: Dict) -> Dict:
    cen, alerta, perg, correta, distr, just = _TEMPLATES[_TEMPLATE_DE.get(p["id"], p["id"])]
    opcoes, letra = _embaralhar(p["id"], correta, [correta, *distr])
    return {
        "cenario": cen, "alerta_soc": alerta, "pergunta": perg,
        "opcoes": opcoes, "opcao_correta": letra,
        "justificacao_resposta": just, "pontuacao_base": 100,
    }


def validar_cenario(d: Dict) -> Dict:
    """Valida o JSON do modelo contra o contrato. Levanta ValueError se inválido."""
    if not isinstance(d, dict):
        raise ValueError("resposta não é um objeto JSON")
    em_falta = [k for k in CHAVES_CENARIO if k not in d]
    if em_falta:
        raise ValueError(f"chaves em falta: {', '.join(em_falta)}")
    op = d["opcoes"]
    if isinstance(op, list) and len(op) == 4:      # tolera lista em vez de dict
        op = {LETRAS[i]: op[i] for i in range(4)}
    if not isinstance(op, dict) or set(op) != set(LETRAS):
        raise ValueError("opcoes tem de ter exatamente as chaves A, B, C, D")
    if any(not isinstance(v, str) or not v.strip() for v in op.values()):
        raise ValueError("opcoes com texto vazio")
    letra = str(d["opcao_correta"]).strip().upper()[:1]
    if letra not in LETRAS:
        raise ValueError("opcao_correta tem de ser A, B, C ou D")
    try:
        pontos = int(d["pontuacao_base"])
    except (TypeError, ValueError):
        pontos = 100
    for k in ("cenario", "alerta_soc", "pergunta", "justificacao_resposta"):
        if not isinstance(d[k], str) or not d[k].strip():
            raise ValueError(f"{k} vazio")
    return {
        "cenario": d["cenario"].strip(), "alerta_soc": d["alerta_soc"].strip(),
        "pergunta": d["pergunta"].strip(), "opcoes": {l: op[l].strip() for l in LETRAS},
        "opcao_correta": letra,
        "justificacao_resposta": d["justificacao_resposta"].strip(),
        "pontuacao_base": max(10, min(200, pontos)),
    }


def _rebaralhar(pid: str, d: Dict, ronda: int = 1) -> Dict:
    """Aplica o baralhamento determinístico também aos cenários vindos do LLM
    (os modelos têm viés para certas letras)."""
    correta = d["opcoes"][d["opcao_correta"]]
    mapa, letra = _embaralhar(pid, correta, list(d["opcoes"].values()), ronda)
    return {**d, "opcoes": mapa, "opcao_correta": letra}


def _prompt_utilizador(p: Dict, ronda: int = 1, anteriores: Optional[List[Dict]] = None) -> str:
    txt = (
        f"PERFIL_UTILIZADOR: {p['grupo']}\n"
        f"FUNCAO_OU_AREA: {p['perfil']}\n"
        f"ATIVO_AFETADO: {p['ativo']} ({p['ip']})\n"
        f"VULNERABILIDADE: {p['vulnerabilidade']}\n"
        f"TIPO_DE_INCIDENTE: {p['incidente']}\n"
        f"RONDA: {ronda} de {NUM_CENARIOS}\n"
        f"FOCO_DA_RONDA: {FOCOS_RONDA.get(ronda, FOCOS_RONDA[1])}\n"
    )
    if anteriores:
        txt += "CENARIOS_JA_USADOS (não repetir situação, alerta nem pergunta):\n"
        txt += "".join(f"- {a['alerta_soc'][:160]} | {a['pergunta']}\n" for a in anteriores)
    return txt + "Gera o cenário em JSON conforme o contrato."


def _gerar_llm(p: Dict, ronda: int = 1, anteriores: Optional[List[Dict]] = None) -> Dict:
    """Gera o cenário com a Anthropic (Claude). O JSON é extraído do texto e validado
    contra o contrato; qualquer desvio levanta exceção e cai no template."""
    import re
    import anthropic
    headers = {"anthropic-workspace-id": config.ANTHROPIC_WORKSPACE_ID} if config.ANTHROPIC_WORKSPACE_ID else None
    client = anthropic.Anthropic(api_key=config.ANTHROPIC_API_KEY, timeout=40, max_retries=1,
                                 default_headers=headers)
    resp = client.messages.create(
        model=config.ANTHROPIC_MODEL,
        max_tokens=4000,   # o raciocínio do modelo conta para o limite: com 1200 o JSON podia ser cortado
        output_config={"effort": "low"},
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": _prompt_utilizador(p, ronda, anteriores) + "\nResponde apenas com o objeto JSON, sem texto adicional."}],
    )
    texto = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    m = re.search(r"\{.*\}", texto, re.DOTALL)
    if not m:
        raise ValueError("sem JSON na resposta")
    return validar_cenario(json.loads(m.group()))


_llm_desativado: Optional[str] = None   # motivo, se o LLM foi desligado nesta sessão


def gerar_cenario(p: Dict, usar_llm: bool = True, ronda: int = 1,
                  anteriores: Optional[List[Dict]] = None) -> Tuple[Dict, str, Optional[str]]:
    """Gera o cenário da ronda do participante. Devolve (cenario, fonte, aviso).

    fonte = 'anthropic' | 'template'. Se o modelo falhar ou devolver JSON fora do
    contrato (2 tentativas), a ronda 1 cai no template e devolve o motivo em `aviso`.
    As rondas seguintes só existem geradas por IA: sem LLM levantam CenarioIndisponivel."""
    global _llm_desativado
    if ronda == RONDA_TREINO:   # prática: sempre o template fixo, igual para todos do grupo
        return cenario_treino(p), "template", None
    aviso = None
    if usar_llm and _llm_desativado:
        aviso = _llm_desativado
    elif usar_llm and config.ANTHROPIC_API_KEY:
        for _ in (1, 2):
            try:
                return _rebaralhar(p["id"], _gerar_llm(p, ronda, anteriores), ronda), "anthropic", None
            except Exception as exc:  # rede, crédito, JSON inválido...
                msg = str(exc).lower()
                if "credit balance" in msg or "billing" in msg or "402" in msg:
                    # Sem crédito não vale a pena insistir: poupa segundos em cada cenário.
                    _llm_desativado = "Anthropic sem créditos (reinicie a API após carregar créditos)"
                    aviso = _llm_desativado
                    break
                if "401" in msg or "authentication" in msg or "invalid x-api-key" in msg:
                    _llm_desativado = "chave Anthropic inválida (401)"
                    aviso = _llm_desativado
                    break
                if "not scoped to a workspace" in msg:
                    _llm_desativado = "chave Anthropic sem workspace — defina ANTHROPIC_WORKSPACE_ID no .env"
                    aviso = _llm_desativado
                    break
                aviso = f"LLM indisponível ({str(exc)[:120]})"
                if not isinstance(exc, ValueError):   # só repete se o JSON veio inválido
                    break
    elif usar_llm:
        aviso = "sem ANTHROPIC_API_KEY no .env"
    if ronda > 1:
        raise CenarioIndisponivel(f"{aviso or 'IA desativada'} — a ronda {ronda} só existe gerada por IA")
    return cenario_template(p), "template", (f"{aviso} — usado template" if aviso else None)


def vista_publica(cenario: Dict) -> Dict:
    """O que o participante pode ver: sem a resposta nem a justificação."""
    return {k: cenario[k] for k in ("cenario", "alerta_soc", "pergunta", "opcoes")}
