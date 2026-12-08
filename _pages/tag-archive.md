---
title: "Tags"
layout: single
permalink: /tags/
classes: wide hn-tags-page
author_profile: false
---

{% assign all_tags = site.tags | sort %}
<p class="hn-tags-intro">{{ all_tags.size }} temas en {{ site.posts.size }} writeups. Cada tag lleva a la lista de writeups filtrada: sin repeticiones, y con el filtro se puede combinar con categoría, plataforma o táctica ATT&amp;CK.</p>

<h2 class="hn-sub">Los más usados</h2>
<div class="hn-tagcloud">
{%- for t in all_tags -%}
  {%- if t[1].size > 1 -%}
  <a class="hn-tag big" href="{{ '/' | relative_url }}?tag={{ t[0] | uri_escape }}">{{ t[0] }} <b>{{ t[1].size }}</b></a>
  {%- endif -%}
{%- endfor -%}
</div>

<h2 class="hn-sub">Todos, de la A a la Z</h2>
<div class="hn-tagcloud">
{%- for t in all_tags -%}
  <a class="hn-tag" href="{{ '/' | relative_url }}?tag={{ t[0] | uri_escape }}">{{ t[0] }} <b>{{ t[1].size }}</b></a>
{%- endfor -%}
</div>
