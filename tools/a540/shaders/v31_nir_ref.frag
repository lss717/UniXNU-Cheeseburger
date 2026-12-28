#version 310 es
precision highp float;
// Independent NIR-frontend reference for the V3.1 A540 AIR fragment shader.
in vec4 v31_color;
layout(location = 0) out vec4 out_color;
void main()
{
    out_color = v31_color;
}