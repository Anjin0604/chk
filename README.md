# EmailScope

Site estático que analisa endereços de e-mail diretamente no navegador.

Verifica até 5.000 endereços por análise: formato, provedor provável, registros MX, SPF, DMARC, tipo de conta, contas de função, erros comuns de digitação e duplicados. Os resultados são agrupados por provedor e podem ser exportados em CSV.

O site não solicita senhas, não tenta acessar caixas postais e não envia mensagens. Formato válido e MX ativo indicam que o domínio recebe e-mails, mas não comprovam que uma caixa individual existe.

Também aceita linhas no formato `email:texto`. Somente o endereço antes do primeiro `:` é analisado; todo o restante é descartado e nunca aparece no resultado ou no CSV.

## Publicar

Em **Settings → Pages**, selecione **GitHub Actions** como origem. O fluxo incluído publicará o `index.html` automaticamente.
