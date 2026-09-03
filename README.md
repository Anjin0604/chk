# Verificador de E-mail Terra

Site e API sem dependências para validar endereços `@terra.com.br`.

## O que verifica

- sintaxe do endereço;
- uso exato do domínio `terra.com.br`;
- existência de registros MX por DNS-over-HTTPS;
- resposta estruturada para integração.

> A API não afirma que uma caixa individual existe. Essa confirmação exige o envio de um código ou link ao destinatário.

## API

```http
GET /api/verify?email=nome@terra.com.br
```

Também aceita `POST /api/verify` com o JSON `{"email":"nome@terra.com.br"}`.

Para verificar até 10 endereços sem senhas:

```http
POST /api/verify-batch
Content-Type: application/json

{"emails":["contato@terra.com.br","endereco-invalido"]}
```

A resposta separa os itens em `valid`, `unknown` e `quarantine` e remove duplicados.

Possíveis estados: `deliverable`, `invalid` e `unknown`.

## Privacidade

As consultas não são armazenadas e a interface não envia mensagens ao endereço informado.
