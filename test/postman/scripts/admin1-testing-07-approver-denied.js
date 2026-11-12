pm.test('HTTP 403', () => pm.response.to.have.status(403));
pm.test('Получен Forbidden', () => {
  pm.expect(pm.response.json().error).to.eql('Forbidden');
});
