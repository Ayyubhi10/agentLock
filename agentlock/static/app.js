document.addEventListener('DOMContentLoaded', () => {
  const tool = document.querySelector('#tool_name');
  const fields = [...document.querySelectorAll('.tool-fields')];
  const updateFields = () => fields.forEach(section => {
    const active = section.dataset.tool === tool?.value;
    section.classList.toggle('d-none', !active);
    section.querySelectorAll('input, textarea, select').forEach(input => {
      input.disabled = !active;
      input.required = active && input.dataset.optional !== 'true';
    });
  });
  if (tool) { tool.addEventListener('change', updateFields); updateFields(); }
  document.querySelectorAll('form[data-confirm]').forEach(form => form.addEventListener('submit', event => {
    if (!window.confirm(form.dataset.confirm)) event.preventDefault();
  }));
  document.querySelectorAll('[data-confirm-approve]').forEach(button => button.addEventListener('click', event => {
    if (!window.confirm(button.dataset.confirmApprove)) event.preventDefault();
  }));
});
