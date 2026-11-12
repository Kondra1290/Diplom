pm.test('HTTP 200', () => pm.response.to.have.status(200));
pm.test('Testing-сертификаты отсутствуют', () => {
  const text = pm.response.text();
  pm.expect(text.toLowerCase()).not.to.include('testing');
  pm.expect(text).not.to.include('3723370D716292573B87FCA3B415DCEF232CB55F');
  pm.expect(text).not.to.include('3723370D716292573B87FCA3B415DCEF232CB560');
  pm.expect(text).not.to.include('3723370D716292573B87FCA3B415DCEF232CB561');
});
