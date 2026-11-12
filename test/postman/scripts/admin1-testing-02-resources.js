pm.test('HTTP 200', () => pm.response.to.have.status(200));
pm.test('Ответ — массив', () => {
  pm.expect(pm.response.json()).to.be.an('array');
});
