pm.test('HTTP 200', () => pm.response.to.have.status(200));
pm.test('Сертификат определён как admin1', () => {
  const body = pm.response.json();
  pm.expect(body.username).to.eql('admin1');
  pm.expect(body.canManageSystem).to.eql(true);
  pm.expect(body.groups).to.include('admins');
});
