# GuardAI-_Agente_Inteligente_para_Ciberseguran-a_e_An-lise_de_Vulnerabilidades



Ao executar o Hermes na pasta app.py foi pedido ao Hermes a seguinte demanda:

Atue como um Especialista em AppSec. Leia o arquivo app.py nesta pasta. 
Identifique se existe alguma vulnerabilidade crítica, explique como um atacante poderia explorá-la, 
cite a técnica correspondente no MITRE ATT&CK e reescreva o código corrigindo a falha de forma segura

Quando executado a devolutiva completa foi:

☤ Hermes
Encontrei o arquivo em agent/app.py (não existe app.py na raiz do projeto). Ele tem uma vulnerabilidade crítica, e duas
bugs que impedem o código de funcionar como está.

VULNERABILIDADE CRÍTICA: INJEÇÃO SQL (CWE-89)

A linha 7 monta a consulta concatenando o usuário e a senha direto no SQL:

  query = f"SELECT * FROM usuarios WHERE usernaeme = '{usuario}' AND password = '{senha}'"

O banco não sabe distinguir "dado" de "código SQL". Quem controla o input controla a consulta.

COMO O ATACANTE EXPLORA

Payload no campo de usuário, com qualquer senha:

  ' OR '1'='1' -- 

A consulta gerada fica:

  SELECT * FROM usuarios WHERE usernaeme = '' OR '1'='1' -- ' AND password = 'qualquer'

O -- comenta o resto da linha (a checagem da senha), e '1'='1' é sempre verdadeiro. O primeiro usuário da tabela é
retornado, então o login passa sem credenciais válidas — contorna a autenticação e, dependendo de quem é o primeiro
registro, pode virar admin.

Também é possível extrair dados com UNION, usando o número de colunas da tabela. No teste, o payload:

  ' UNION SELECT id, username, password FROM usuarios -- 

devolveu o registro admin e a senha em texto puro. Vale notar que o sqlite3 do Python não executa várias instruções com
execute(), então um ; DROP TABLE provavelmente não roda aqui; o dano real nesta aplicação é bypass de login e vazamento
de dados.

OBSERVAÇÃO IMPORTANTE SOBRE O CÓDIGO ATUAL

O arquivo tem dois erros de digitação: usernaeme (deveria ser username) e fatchone (deveria ser fetchone). Testando o
código exatamente como está, ele falha antes de qualquer retorno:

  OperationalError: no such column: usernaeme

Ou seja, hoje a função nem chega a comparar a senha. Mas isso não reduz o risco: a injeção é construída e executada no
banco, e assim que o desenvolvedor corrigir os typos (como qualquer pessoa faria), o bypass funciona. Verifiquei isso:
com os typos corrigidos e o mesmo f-string, admin com senha errada retornou "Acesso permitido!", e o payload ' OR 1=1
--  também. A vulnerabilidade é real no código que foi escrito; os typos são só um defeito separado que está mascarando
o comportamento hoje.

MITRE ATT&CK

T1190 - Exploit Public-Facing Application (Initial Access): o atacante explora a falha num endpoint acessível
externamente para entrar no sistema.

T1078 - Valid Accounts: depois do bypass, ele usa a conta válida (por exemplo admin) que o erro de autenticação acabou
de conceder. A técnica é a mesma de quem tem a senha, e por isso é difícil de distinguir nas logs.

Referência auxiliar: CWE-89 (injeção SQL). A atribuição a ATT&CK é aproximada, porque a técnica descreve comportamento
do atacante, não a falha do código.

SEGUNDA VULNERABILIDADE CRÍTICA: SENHA EM TEXTO PURO

A coluna password é comparada diretamente. Isso significa que a senha existe legível no banco. Qualquer vazamento do
banco (backup, permissão errada, SQL injection própria) expõe todas as senhas, e as pessoas costumam reutilizá-las em
outros serviços. A correção não é apenas "hashear na hora de comparar": a senha precisa estar guardada como hash desde
o início. Use scrypt, bcrypt ou Argon2 (esta versão usa scrypt do Python, sem dependência externa) e compare em código,
nunca na cláusula SQL.

O QUE MUDEI

Criei agent/app_secure.py sem alterar o original. As mudanças:

- Consulta parametrizada com ? e tupla de parâmetros. O valor do usuário nunca é interpretado como SQL. É a correção da
  vulnerabilidade.
- Seleção apenas da coluna necessária (senha_hash) em vez de SELECT *.
- Verificação de senha com scrypt + sal por usuário e hmac.compare_digest (comparação em tempo constante, sem vazar por
  tempo de comparação).
- Hash descartável para usuário inexistente, para que o tempo de resposta não revele quais usernames existem.
- closing no conexão, para fechar mesmo com erro (o original vazava conexão quando a exceção acontecia).
- Mensagens genéricas e tratamento de erro do banco sem vazar detalhes.
- Validação de tipo e de campos vazios, como camada extra (não substitui a consulta parametrizada).

Uma limitação importante: a função espera uma tabela com username e senha_hash. As senhas atuais em texto puro precisam
ser migradas para hashes (script único, ou redefinição forçada de senha). Sem essa migração, a nova versão não
autentica ninguém, porque a coluna senha_hash não existe no banco atual.

O CÓDIGO CORRIGIDO

agent/app_secure.py:

  import hashlib
  import hmac
  import os
  import sqlite3
  from contextlib import closing

  CAMINHO_BANCO = "banco_de_dados.db"

  SCRYPT_N = 2 ** 14
  SCRYPT_R = 8
  SCRYPT_P = 1
  SCRYPT_DKLEN = 32

  HASH_INCORRETO = (
      "scrypt$46341a6f9eafc103b46bcde4ffd04434$"
      "af62f77a0aab7e7072b0df5368617a036756899d2fbdd96c60c75cde9ec3f6e8"
  )

  def hash_senha(senha: str) -> str:
      sal = os.urandom(16)
      digest = hashlib.scrypt(
          senha.encode("utf-8"),
          salt=sal,
          n=SCRYPT_N,
          r=SCRYPT_R,
          p=SCRYPT_P,
          dklen=SCRYPT_DKLEN,
      )
      return f"scrypt${sal.hex()}${digest.hex()}"

  def _verificar_hash(senha: str, armazenado: str) -> bool:
      try:
          algoritmo, sal_hex, digest_hex = armazenado.split("$")
          if algoritmo != "scrypt":
              return False
          sal = bytes.fromhex(sal_hex)
          esperado = bytes.fromhex(digest_hex)
      except (ValueError, AttributeError):
          return False

      calculado = hashlib.scrypt(
          senha.encode("utf-8"),
          salt=sal,
          n=SCRYPT_N,
          r=SCRYPT_R,
          p=SCRYPT_P,
          dklen=SCRYPT_DKLEN,
      )
      return hmac.compare_digest(calculado, esperado)

  def fazer_login(usuario: str, senha: str) -> str:
      if not isinstance(usuario, str) or not isinstance(senha, str):
          return "Acesso negado."
      if not usuario or not senha:
          return "Acesso negado."

      try:
          with closing(sqlite3.connect(CAMINHO_BANCO)) as conexao:
              cursor = conexao.cursor()
              cursor.execute(
                  "SELECT senha_hash FROM usuarios WHERE username = ?",
                  (usuario,),
              )
              linha = cursor.fetchone()
      except sqlite3.Error:
          return "Acesso negado."

      if linha is None:
          _verificar_hash(senha, HASH_INCORRETO)
          return "Acesso negado."

      if _verificar_hash(senha, linha[0]):
          return "Acesso permitido!"
      return "Acesso negado."

TESTE QUE RODEI DE VERDADE

Criei um banco de teste e executei as três versões:

  1. codigo original exatamente como esta no app.py
     excecao: OperationalError - no such column: usernaeme

  2. mesmo SQL, com os typos corrigidos
     login legitimo admin/Admin@123: Acesso permitido!
     login invalido admin/errada:    Acesso negado.
     BYPASS admin/'qualquer':        Acesso permitido!
     BYPASS usuario nao existente:   Acesso permitido!
     extracao com UNION: [(1, 'admin', 'Admin@123')]

  3. versao corrigida (app_secure.py)
     login legitimo admin/Admin@123: Acesso permitido!
     senha errada admin/errada:      Acesso negado.
     BYPASS admin/'qualquer':        Acesso negado.
     BYPASS usuario nao existente:   Acesso negado.
     usuario inexistente:            Acesso negado.
     senha vazia:                    Acesso negado.

Ou seja: a versão corrigida bloqueia o bypass e continua permitindo o login legítimo.

O QUE AINDA FALTA (fora desta função)

Esta função corrige a autenticação, mas um sistema seguro precisa de mais: limite de tentativas e bloqueio por conta/IP
para resistir a tentativa adivinhada, HTTPS para não expor senha em trânsito, sessão ou token após o login (o retorno
de texto não é autenticação por si só), usuário de banco com permissão mínima, e log de eventos de falha sem registrar
senhas. Se a aplicação montar nomes de tabela ou coluna a partir de input, isso não pode ser parametrizado com ?; nesse
caso use lista fixa de opções permitidas.




Logo após o código foi corrigido e a seguinte devolutiva foi dada:

Após a correção do código verifique se ainda há a vulnerabilidade de sqlinjection

e a devolutiva do Hermes foi:

☤ Hermes
Sim, a SQL Injection foi mitigada no agent/app.py atual. Varredura estática e testes dinâmicos, com resultados reais.

O QUE MUDOU NO ARQUIVO

A consulta agora é constante e o valor do usuário vai como parâmetro (agent/app.py:60-64):

  cursor.execute(
      "SELECT senha_hash FROM usuarios WHERE username = ?",
      (usuario,),
  )

Não há mais f-string, concatenação, % nem .format montando SQL. A senha também não é comparada no banco: a função busca
o hash e verifica com scrypt + hmac.compare_digest.

VARRAZÃO ESTÁTICA (AST do Python)

  execute/executemany/executescript: 1 chamada
  consultas não constantes: 0
  f-strings com SQL: 0
  format/%/concatenação usados como query: 0

O único execute recebe uma string literal e uma tupla de parâmetros. Não há montagem dinâmica de consulta em nenhum
ponto do arquivo.

TESTE DINÂMICO (banco de teste com usuários hasheados)

  login legitimo admin/Admin@123:        Acesso permitido!
  login legitimo o'brien/Senha@456:      Acesso permitido!
  senha errada admin/errada:             Acesso negado.
  usuario inexistente:                   Acesso negado.
  senha vazia:                           Acesso negado.

Payloads com senha "qualquer", todos bloqueados:

  ' OR '1'='1' --                 -> Acesso negado.
  ' OR 1=1 --                     -> Acesso negado.
  admin' --                       -> Acesso negado.
  admin' OR '1'='1                -> Acesso negado.
  ' OR '1'='1' /*                 -> Acesso negado.
  ' UNION SELECT id, username, senha_hash FROM usuarios --  -> Acesso negado.
  '; DROP TABLE usuarios; --      -> Acesso negado.
  ' OR username LIKE '%           -> Acesso negado.
  " OR "1"="1" --                 -> Acesso negado.

A tabela usuarios continuou existindo depois dos payloads. O teste com o usuário o'brien é o mais revelador: o
apóstrofo é tratado como dado, não como fechamento de string, então login legítimo com apóstrofo no nome ainda
funciona. Isso confirma que a parametrização está correta, e não apenas que os payloads que eu testei falharam.

RESSALVAS QUE NÃO SÃO SQLI, MAS IMPORTAM

1. Schema: a função agora exige a coluna senha_hash. Se o banco real ainda tem a coluna password com senha em texto
   puro, a função vai negar todo login (erro tratado como negado). A migração para hashes ainda precisa ser feita — é
   parte da correção, não opcional.

2. Rate limiting: não existe limite de tentativas. A injeção está fechada, mas adivinhar senhas continua possível. Isso
   deve ficar na camada de aplicação/servidor.

3. O arquivo retorna strings ("Acesso permitido!"), não sessão/token. A autenticação precisa vir com sessão segura,
   HTTPS e cookies com flags adequados na camada web.

4. Existe agent/app_secure.py com o mesmo conteúdo, duplicado. Quer que eu remova para não haver duas versões
   divergindo no futuro?

Resumindo: a falha crítica de SQL Injection está corrigida e verificada em agent/app.py. As ressalvas acima são defesa
em profundidade e migração de dados, não falhas reabertas na consulta.


## ENSINANDO A HABILIDADE AO AGENTE.

Skill responsável por ensinar análise de vulnerabilidades.

Objetivo

Ajudar estudantes a entender:

conceitos de segurança;
identificação de riscos;
impacto de vulnerabilidades;
boas práticas de correção.
Fluxo
Entender o cenário
Coletar informações
Explicar o risco
Apresentar melhorias
Ensinar prevenção

Após criar o SKILL.md e o README.md e colocar neles os parametros das novas skills segue os códigos:

Skill.md

---
name: vulnerability-analysis
description: Use quando o estudante quiser analisar vulnerabilidades, entender riscos de segurança, avaliar falhas em sistemas ou aprender boas práticas de proteção.
---


# Skill: Análise de Vulnerabilidades


Ajuda estudantes a compreender vulnerabilidades de segurança da informação usando uma abordagem defensiva e didática.


O objetivo não é apenas apontar problemas, mas ensinar como profissionais de segurança pensam
durante uma análise.


---


# Quando usar


Use esta skill quando o estudante:


- mencionar vulnerabilidades;
- perguntar sobre CVEs;
- falar sobre falhas de segurança;
- quiser avaliar um servidor;
- quiser entender riscos;
- pedir melhorias de segurança;
- quiser aprender análise defensiva.


---


# Processo


## 1. Entenda o cenário

Antes de analisar qualquer vulnerabilidade, descubra o contexto.


Pergunte:


- Qual sistema está sendo analisado?
- É um ambiente de estudo ou produção?
- Qual tecnologia está envolvida?
- Qual comportamento ou problema foi observado?


Se faltar informação, não assuma.


Explique quais dados são necessários.


---

## 2. Explique o conceito


Antes de falar de correção:


Explique:


- o que é a vulnerabilidade;
- por que ela acontece;
- qual princípio de segurança ela afeta.


Use linguagem adequada ao nível do estudante.


---


## 3. Analise o risco


Explique:


### Vulnerabilidade identificada


Nome técnico da falha.


### Impacto


O que poderia acontecer caso ela fosse explorada.


### Probabilidade


Qual a chance de ocorrer.


## Severidade


Classifique:

- Baixa
- Média
- Alta
- Crítica

Explique o motivo


---


## 4. Mostre como profissionais investigam


Explique o processo de análise.


Exemplos:


- verificar versões;
- analisar configurações;
- revisar logs;
- entender serviços expostos;
- comparar com boas práticas.


Não entregue apenas comandos.


Explique primeiro o objetivo de cada investigação.


---


## 5. Recomende melhorias

Sempre apresente medidas defensivas.


Exemplos:


- atualizar sistemas;
- aplicar correções;
- melhorar autenticação;
- reduzir exposição;
- configurar controles de acesso;
- monitorar eventos.


Explique o motivo de cada recomendação.


---


## 5. Recomende melhorias


Sempre apresente medidas defensivas.


Exemplos:


- atualizar sistemas;
- aplicar correções;
- melhorar autenticação;
- reduzir exposição;
- configurar controles de acesso;
- monitorar eventos.

Explique o motivo de cada recomendação.


---


## 6. Verifique o aprendizado

Finalize com pergunta que verifiquem o aprendizado, como:

## Resumo


Explicação simples do problema.


## Conceito


O que é a vulnerabilidade.


## Impacto


Qual risco ela representa.


## Investigação


Como um profissional analisaria.


# Regras


Nunca:


- incentive ataques contra sistemas reais;
- forneça instruções para invasão;
- trate uma hipótese como certeza.


Sempre: 


- ensine segurança defensiva;
- explique o reciocínio;
- incentive ambientes de laboratório;
- desenvolva pensamento crítico.


readme.md

# Vulnerability Analysis Skill

Skill responsável por ensinar análise de vulnerabilidades.

## Objetivo

Ajudar estudantes a entender:

- conceitos de segurança;
- identificação de riscos;
- impacto de vulnerabilidades;
- boas práticas de correção.

## Fluxo

1. Entender o cenário
2. Coletar informações
3. Explicar o risco
4. Apresentar melhorias
5. Ensinar prevenção


Logo após essas definições precisamos realizar alterações no secure basics, para poder introduzir os fundamentos de segurança de informação que foi a skill escolhida.
Persona.md para alterar a personalidade do agente e por fim agents.md para poder inserir a nova skill dentro do agente.

Todas as imagens seguem em anexo na pasta /imagens
