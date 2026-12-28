#version 310 es
// Independent NIR-frontend reference for the V3.1 A540 AIR vertex shader.
layout(location = 0) in vec2 xy;
layout(location = 1) in vec4 color;
out vec4 v31_color;
void main()
{
    gl_Position = vec4(xy, 0.0, 1.0);
    v31_color = color;
}