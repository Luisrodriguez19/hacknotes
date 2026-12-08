---
title: "Cobertura MITRE ATT&CK"
permalink: /attack/
layout: single
classes: wide
author_profile: false
toc: false
excerpt: "Mapa de las técnicas ATT&CK que ya practiqué y documenté, con su contraparte defensiva."
---

{% include hn-stats.html %}

Mapa vivo: se **genera solo** a partir del front matter (`attack:`) de cada writeup. Cada ficha es una técnica
que practiqué en laboratorio autorizado; el número indica en cuántos writeups aparece.
Hoy: **{{ hn_tech }} técnicas** en **{{ hn_tactics }} de 14 tácticas** (Enterprise).

<p class="hn-legend">Solo se listan las técnicas cubiertas, no la matriz completa. El mapeo es mi criterio de autor: contrástalo con la <a href="https://attack.mitre.org/" target="_blank" rel="noopener">base oficial</a>.</p>

<div class="hn-matrix">
{%- for tac in site.data.attack_tactics -%}
  {%- assign tids = "" -%}
  {%- for p in site.posts -%}{%- for t in p.attack -%}{%- if t.tactic == tac.name -%}{%- assign tids = tids | append: t.id | append: "|" -%}{%- endif -%}{%- endfor -%}{%- endfor -%}
  {%- assign tlist = tids | split: "|" | uniq -%}
  <div class="hn-tac{% if tlist.size == 0 %} empty{% endif %}">
    <div class="hn-tac__h">{% if tlist.size > 0 %}<a href="{{ '/' | relative_url }}?tac={{ tac.name | uri_escape }}" title="Ver writeups de esta táctica">{{ tac.name }}</a>{% else %}{{ tac.name }}{% endif %}<span class="hn-tac__n">{% if tlist.size > 0 %}{{ tlist.size }}{% endif %}</span><small>{{ tac.id }}</small></div>
    <div class="hn-tac__body">
    {%- for tid in tlist -%}
      {%- assign cnt = 0 -%}{%- assign tname = "" -%}{%- assign ptitles = "" -%}
      {%- for p in site.posts -%}{%- for t in p.attack -%}{%- if t.id == tid -%}{%- assign cnt = cnt | plus: 1 -%}{%- assign tname = t.name -%}{%- assign ptitles = ptitles | append: p.title | append: " | " -%}{%- endif -%}{%- endfor -%}{%- endfor -%}
      <a class="hn-tech{% if cnt > 1 %} x2{% endif %}" href="https://attack.mitre.org/techniques/{{ tid | replace: '.', '/' }}/" target="_blank" rel="noopener" title="{{ ptitles | escape }}"><b>{{ tid }}</b><span>{{ tname }}</span><em>{{ cnt }} writeup{% if cnt > 1 %}s{% endif %}</em></a>
    {%- endfor -%}
    </div>
  </div>
{%- endfor -%}
</div>

## Por writeup

{% for p in site.posts %}{% if p.attack %}
### [{{ p.title }}]({{ p.url | relative_url }})
{% for t in p.attack %}<a class="hn-chip t" href="https://attack.mitre.org/techniques/{{ t.id | replace: '.', '/' }}/" target="_blank" rel="noopener">{{ t.id }} · {{ t.name }}</a>{% endfor %}
{% endif %}{% endfor %}
